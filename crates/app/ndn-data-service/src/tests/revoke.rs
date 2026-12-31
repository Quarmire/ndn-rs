//! A device of the person's is removed: what stood stands afterwards.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use ndn_join::Offer;
use ndn_object::{KIND_DATA_MIN, KIND_SAID_AGAIN};
use ndn_packet::Name;
use ndn_policy::PolicyId;
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_security::{FirstVerified, RecordBound, RevocationCut, suspect_codec};
use ndn_sync::test_kit::Life;
use tokio::sync::oneshot;

use super::world::{Dev, World, clock, hours_pass, until};
use super::{heads, is};
use crate::{Event, KeptOfKey, LetGo, LostKey, Ready, Sharing, Told, What};

const EVERYBODY: &[&str] = &["alice", "bob"];

/// alice's laptop, phone and tablet and bob's phone in one collection, in which both write.
pub(super) struct Four {
    pub(super) w: World,
    pub(super) laptop: Dev,
    pub(super) phone: Dev,
    pub(super) tablet: Dev,
    pub(super) bob: Dev,
    pub(super) p: PolicyId,
    _online: Vec<Box<dyn std::any::Any>>,
}

pub(super) async fn four(sharing: Sharing) -> Four {
    let mut w = World::new().await;
    let alice = w.people.get_mut("alice").unwrap();
    let laptop = alice.ns.clone().append("admin").append("laptop");
    alice.rooted = Some(laptop.append("KEY").append("1"));
    alice.publish();
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let phone = w.device("alice", "admin/phone", EVERYBODY).await;
    let tablet = w.device("alice", "admin/tablet", EVERYBODY).await;
    let bob = w.device("bob", "member/phone", EVERYBODY).await;
    let online: Vec<Box<dyn std::any::Any>> = vec![Box::new(w.publishes("bob").await)];
    laptop.service.parts().refresh(&w.ns("bob")).await.unwrap();
    let p = laptop.service.create([1; 16], sharing).await.unwrap();
    let code = laptop.service.invite(&p, Offer::default()).await.unwrap();
    bob.service.join(&code.text).await.unwrap();
    let want = heads(&laptop, &p).await;
    for d in [&phone, &tablet] {
        let by = laptop.device();
        d.service.follow(&p, &want, &by).await.unwrap();
        until(120, async || heads(d, &p).await == want).await;
        // What the others changed is built on from here.
        d.service.parts().refresh(&w.ns("alice")).await.unwrap();
    }
    Four {
        w,
        laptop,
        phone,
        tablet,
        bob,
        p,
        _online: online,
    }
}

pub(super) async fn put(d: &Dev, p: &PolicyId, path: &str, value: &str) -> Result<(), Refused> {
    let (path, value) = (
        path.parse().unwrap(),
        Bytes::copy_from_slice(value.as_bytes()),
    );
    let mut id = [0; 16];
    getrandom::getrandom(&mut id).unwrap();
    d.service
        .put(p, &path, &value, &id, false)
        .await
        .map(|_| ())
}

/// What stands at `path`: the value, whose it is, and how many versions stand.
pub(super) async fn at(d: &Dev, p: &PolicyId, path: &str) -> Option<(String, Name, usize)> {
    let path: Name = path.parse().unwrap();
    let kept = d.service.read(p, &path).await.ok()??;
    let value = String::from_utf8(kept.value?.to_vec()).unwrap();
    Some((value, kept.by, kept.heads.len()))
}

impl Four {
    fn all(&self) -> [&Dev; 4] {
        [&self.laptop, &self.phone, &self.tablet, &self.bob]
    }

    /// `d` writes, and everybody of `see` has it.
    pub(super) async fn writes(&self, d: &Dev, path: &str, value: &str, see: &[&Dev]) {
        // Somebody listed before their key was known has theirs after a round.
        until(900, async || put(d, &self.p, path, value).await.is_ok()).await;
        for x in see {
            let there = || async { at(x, &self.p, path).await.map(|v| v.0) };
            let want = (!value.is_empty()).then(|| value.to_owned());
            until(600, async || there().await == want).await;
        }
    }

    /// Another device of alice's, which has her encryption key of now and none before it, and
    /// follows the collection.
    async fn another(&self, name: &str) -> Dev {
        let name = format!("admin/{name}");
        let d = self.w.device("alice", &name, EVERYBODY).await;
        let (want, by) = (heads(&self.laptop, &self.p).await, self.laptop.device());
        d.service.follow(&self.p, &want, &by).await.unwrap();
        d
    }

    /// The next version of alice's trust context revokes `of`, lost at `lost_at`.
    pub(super) fn revokes(&mut self, of: &[&LostKey], kept: &[KeptOfKey]) {
        let person = self.w.people.get_mut("alice").unwrap();
        for l in of {
            let mut cut = RevocationCut::new(l.key.clone());
            cut.set_lost_at(l.lost_at);
            if let Some(kept) = kept.iter().find(|k| k.key == l.key) {
                cut.set_key_digest(kept.digest);
                for full in &kept.exact {
                    cut.readmit(full.clone()).unwrap();
                }
            }
            person.cuts.push(cut);
        }
        person.publish();
    }

    /// The agents of `whom` hold everybody's contexts as they are now.
    pub(super) fn told(&self, whom: &[&Dev]) {
        for d in whom {
            let now = self.w.contexts(EVERYBODY);
            d.kept.agent().contexts.send_replace(now);
        }
    }
}

fn lost(d: &Dev, lost_at: u64) -> LostKey {
    LostKey {
        key: d.service.parts().me.key.clone(),
        digest: None,
        lost_at,
    }
}

fn holds(d: &Dev, w: &World, version: usize) -> bool {
    let held = d.service.parts().validator.keyring().held(&w.ns("alice"));
    held.is_some_and(|c| c.version() == version as u64)
}

pub(super) fn alerts(d: &Dev) -> Vec<What> {
    let (told, _) = d.service.parts().alerts.listen();
    told.into_iter().map(|a| a.what).collect()
}

/// wy18 (W1n): v1 by the laptop without Bob, v2 by the tablet with him; the tablet is removed (and
/// in the second part lost in a recovery) with no other device of hers on. Bob writes and reads:
/// `RetryLater` 128, also after a restart, and his open stream waits. When the laptop comes back
/// and signs v3, all goes on by itself. A writer the fallen rules had removed, or someone they
/// never named as a writer, still gets `AskOwner`.
#[tokio::test(start_paused = true)]
async fn wy18_rules_that_fell_with_a_device_wait_instead_of_refusing() {
    use futures::StreamExt;
    use ndn_channel::{Got, Select};
    use ndn_data_client::Options;

    let is_fell = |e: &Refused| {
        is(e, NextStep::RetryLater, 128)
            && e.why.contains("changed their devices")
            && e.why.contains("for a new code")
    };

    for sharing in [Sharing::Shared, Sharing::Public] {
        let mut f = four(sharing).await;
        let q = f.laptop.service.create([9; 16], sharing).await.unwrap();
        put(&f.laptop, &q, "/first", "laptop's").await.unwrap();
        let want = heads(&f.laptop, &q).await;
        let by = f.laptop.device();
        f.tablet.service.follow(&q, &want, &by).await.unwrap();
        until(300, async || heads(&f.tablet, &q).await == want).await;
        let offer = Offer {
            role: ndn_join::Role::Write,
            ..Offer::default()
        };
        let code = f.tablet.service.invite(&q, offer).await.unwrap();
        f.bob.service.join(&code.text).await.unwrap();
        until(900, async || at(&f.bob, &q, "/first").await.is_some()).await;
        until(900, async || put(&f.bob, &q, "/bob", "b").await.is_ok()).await;
        // The laptop hears v2 before the tablet is removed, so it can confirm it once back on.
        let v2 = heads(&f.tablet, &q).await;
        until(300, async || heads(&f.laptop, &q).await == v2).await;

        // Carol never got a key or writer right in q, yet holds its packets.
        let carol =
            f.w.device("carol", "member/phone", &["alice", "bob", "carol"])
                .await;
        carol
            .service
            .follow(&q, &v2, &f.tablet.device())
            .await
            .unwrap();
        until(300, async || heads(&carol, &q).await == v2).await;

        let data = f.bob.service.data(Options::default()).await.unwrap();
        let c = data.open_collection(&q.prefix()).await.unwrap();
        let mut items = Box::pin(c.get(Select::Prefix(Name::root())).await.unwrap());
        // Drain what stands before the revocation.
        while tokio::time::timeout(Duration::from_secs(2), items.next())
            .await
            .is_ok()
        {}

        hours_pass(1);
        let gone = lost(&f.tablet, clock());
        hours_pass(1);
        let laptop_kept = f.laptop.kept.clone();
        for d in [&f.laptop, &f.phone, &f.tablet] {
            d.service.close().await.unwrap();
        }
        f.revokes(&[&gone], &[]);
        let version = f.w.people["alice"].contexts.len();
        f.told(&[&f.bob]);
        carol
            .kept
            .agent()
            .contexts
            .send_replace(f.w.contexts(&["alice", "bob", "carol"]));
        until(900, async || holds(&f.bob, &f.w, version)).await;
        until(900, async || holds(&carol, &f.w, version)).await;
        tokio::time::sleep(Duration::from_secs(10)).await;

        // Bob writes: RetryLater 128, not AskOwner.
        let e = put(&f.bob, &q, "/while", "x").await.unwrap_err();
        assert!(is_fell(&e), "{sharing:?}: {e}");
        // Carol, never a writer in v2: AskOwner 128.
        let ce = put(&carol, &q, "/while", "x").await.unwrap_err();
        assert!(is(&ce, NextStep::AskOwner, 128), "{sharing:?}: {ce}");
        if sharing == Sharing::Shared {
            let path = "/first".parse().unwrap();
            let e = f.bob.service.read(&q, &path).await.unwrap_err();
            assert!(is_fell(&e), "{e}");
            // Stream waits; does not end with KeptEnded.
            let got = tokio::time::timeout(Duration::from_secs(10), items.next()).await;
            assert!(got.is_err(), "stream ended or gave something: {got:?}");
        }

        // Survives a restart of Bob's service (the tombstone keeps the two facts on disk).
        let bob_kept = f.bob.kept.clone();
        drop(items);
        drop(c);
        data.close().await.unwrap();
        f.bob.service.close().await.unwrap();
        let bob = bob_kept.open().await.unwrap();
        f.told(&[&bob]);
        let e = put(&bob, &q, "/while", "x").await.unwrap_err();
        assert!(is_fell(&e), "after restart ({sharing:?}): {e}");
        if sharing == Sharing::Shared {
            let path = "/first".parse().unwrap();
            let e = bob.service.read(&q, &path).await.unwrap_err();
            assert!(is_fell(&e), "after restart: {e}");
        }

        // Open a fresh stream on Bob once laptop is back (and also test an open stream resuming):
        // First open laptop, tell it the revocation, let it confirm v3.
        let data = bob.service.data(Options::default()).await.unwrap();
        let c = data.open_collection(&q.prefix()).await.unwrap();
        let mut items = if sharing == Sharing::Shared {
            // Opening a new stream while fallen is RetryLater 128.
            let e = c.get(Select::Prefix(Name::root())).await.unwrap_err();
            assert!(is_fell(&e), "new stream while fallen: {e}");
            None
        } else {
            Some(Box::pin(c.get(Select::Prefix(Name::root())).await.unwrap()))
        };

        let laptop = laptop_kept.open().await.unwrap();
        f.told(&[&laptop]);
        until(900, async || holds(&laptop, &f.w, version)).await;
        until(900, async || {
            put(&laptop, &q, "/after", "back").await.is_ok()
        })
        .await;
        until(900, async || put(&bob, &q, "/bob2", "ok").await.is_ok()).await;
        until(900, async || {
            at(&bob, &q, "/after").await.map(|v| v.0) == Some("back".into())
        })
        .await;
        if let Some(items) = items.as_mut() {
            let mut saw = false;
            while let Ok(Some(next)) =
                tokio::time::timeout(Duration::from_secs(10), items.next()).await
            {
                if let Ok(Got::Kept(k)) = next
                    && k.path == "/after".parse().unwrap()
                {
                    saw = true;
                    break;
                }
            }
            assert!(saw, "stream did not resume");
        }
        // Once v3 is in force, fallen_access is empty and Carol gets AskOwner (no fallen rules).
        if sharing == Sharing::Shared {
            until(900, async || {
                heads(&carol, &q).await == heads(&laptop, &q).await
            })
            .await;
            let fa = carol
                .service
                .parts()
                .policy
                .fallen_access(&q)
                .await
                .unwrap();
            assert_eq!(fa, ndn_policy::FallenAccess::default());
            let ce = put(&carol, &q, "/after", "x").await.unwrap_err();
            assert!(is(&ce, NextStep::AskOwner, 128), "carol after v3: {ce}");
        }
        drop(items);
        drop(c);
        data.close().await.unwrap();
        bob.service.close().await.unwrap();
        laptop.service.close().await.unwrap();
        carol.service.close().await.unwrap();
    }

    // Open stream on Shared waits through the revocation and resumes by itself when v3 arrives.
    {
        let mut f = four(Sharing::Shared).await;
        let q = f
            .laptop
            .service
            .create([10; 16], Sharing::Shared)
            .await
            .unwrap();
        put(&f.laptop, &q, "/first", "laptop's").await.unwrap();
        let want = heads(&f.laptop, &q).await;
        f.tablet
            .service
            .follow(&q, &want, &f.laptop.device())
            .await
            .unwrap();
        until(300, async || heads(&f.tablet, &q).await == want).await;
        let offer = Offer {
            role: ndn_join::Role::Write,
            ..Offer::default()
        };
        let code = f.tablet.service.invite(&q, offer).await.unwrap();
        f.bob.service.join(&code.text).await.unwrap();
        until(900, async || at(&f.bob, &q, "/first").await.is_some()).await;
        let v2 = heads(&f.tablet, &q).await;
        until(300, async || heads(&f.laptop, &q).await == v2).await;

        let data = f.bob.service.data(Options::default()).await.unwrap();
        let c = data.open_collection(&q.prefix()).await.unwrap();
        let mut items = Box::pin(c.get(Select::Prefix(Name::root())).await.unwrap());
        while tokio::time::timeout(Duration::from_secs(2), items.next())
            .await
            .is_ok()
        {}

        hours_pass(1);
        let gone = lost(&f.tablet, clock());
        hours_pass(1);
        let laptop_kept = f.laptop.kept.clone();
        for d in [&f.laptop, &f.phone, &f.tablet] {
            d.service.close().await.unwrap();
        }
        f.revokes(&[&gone], &[]);
        let version = f.w.people["alice"].contexts.len();
        f.told(&[&f.bob]);
        until(900, async || holds(&f.bob, &f.w, version)).await;
        let got = tokio::time::timeout(Duration::from_secs(10), items.next()).await;
        assert!(got.is_err(), "shared stream ended while fallen: {got:?}");

        let laptop = laptop_kept.open().await.unwrap();
        f.told(&[&laptop]);
        until(900, async || holds(&laptop, &f.w, version)).await;
        until(900, async || {
            put(&laptop, &q, "/resumed", "yes").await.is_ok()
        })
        .await;
        let mut saw = false;
        while let Ok(Some(next)) = tokio::time::timeout(Duration::from_secs(30), items.next()).await
        {
            if let Ok(Got::Kept(k)) = next
                && k.path == "/resumed".parse().unwrap()
            {
                saw = true;
                break;
            }
        }
        assert!(saw, "shared stream did not resume after v3");
        drop(items);
        drop(c);
        data.close().await.unwrap();
        laptop.service.close().await.unwrap();
    }

    // Bob removed in v2 (v2a added him, v2b let him go, both by tablet; tablet removed): AskOwner.
    {
        let mut f = four(Sharing::Shared).await;
        let q = f
            .laptop
            .service
            .create([11; 16], Sharing::Shared)
            .await
            .unwrap();
        put(&f.laptop, &q, "/first", "laptop's").await.unwrap();
        let want = heads(&f.laptop, &q).await;
        f.tablet
            .service
            .follow(&q, &want, &f.laptop.device())
            .await
            .unwrap();
        until(300, async || heads(&f.tablet, &q).await == want).await;
        let offer = Offer {
            role: ndn_join::Role::Write,
            ..Offer::default()
        };
        let code = f.tablet.service.invite(&q, offer).await.unwrap();
        f.bob.service.join(&code.text).await.unwrap();
        until(900, async || at(&f.bob, &q, "/first").await.is_some()).await;
        f.tablet.lets_go(&q, &f.w.ns("bob")).await;
        let v2b = heads(&f.tablet, &q).await;
        until(300, async || heads(&f.bob, &q).await == v2b).await;

        hours_pass(1);
        let gone = lost(&f.tablet, clock());
        hours_pass(1);
        for d in [&f.laptop, &f.phone, &f.tablet] {
            d.service.close().await.unwrap();
        }
        f.revokes(&[&gone], &[]);
        let version = f.w.people["alice"].contexts.len();
        f.told(&[&f.bob]);
        until(900, async || holds(&f.bob, &f.w, version)).await;
        tokio::time::sleep(Duration::from_secs(10)).await;

        let e = put(&f.bob, &q, "/x", "x").await.unwrap_err();
        assert!(is(&e, NextStep::AskOwner, 128), "removed in v2 write: {e}");
        let path = "/first".parse().unwrap();
        let e = f.bob.service.read(&q, &path).await.unwrap_err();
        assert!(is(&e, NextStep::AskOwner, 129), "removed in v2 read: {e}");
    }

    // Recovery: Alice's old root is revoked; laptop is re-certified under the new root so v1 is
    // in force again, while tablet's v2 (with Bob) fell because its CA is gone.
    {
        let mut f = four(Sharing::Shared).await;
        let q = f
            .laptop
            .service
            .create([12; 16], Sharing::Shared)
            .await
            .unwrap();
        put(&f.laptop, &q, "/first", "laptop's").await.unwrap();
        let want = heads(&f.laptop, &q).await;
        f.tablet
            .service
            .follow(&q, &want, &f.laptop.device())
            .await
            .unwrap();
        until(300, async || heads(&f.tablet, &q).await == want).await;
        let offer = Offer {
            role: ndn_join::Role::Write,
            ..Offer::default()
        };
        let code = f.tablet.service.invite(&q, offer).await.unwrap();
        f.bob.service.join(&code.text).await.unwrap();
        until(900, async || at(&f.bob, &q, "/first").await.is_some()).await;
        let laptop_agent = Arc::clone(f.laptop.kept.agent());
        for d in [&f.laptop, &f.phone, &f.tablet] {
            d.service.close().await.unwrap();
        }
        hours_pass(1);
        let alice = f.w.people.get_mut("alice").unwrap();
        let main = alice
            .ns
            .clone()
            .append("admin")
            .append("new")
            .append("KEY")
            .append("1");
        alice.recovers(&main, Vec::new()).await;
        // Laptop gets certified under the new root so v1 is in force again at Bob's.
        laptop_agent.events.lock().take();
        laptop_agent.gets_certificate(&f.w.people["alice"]).await;
        let laptop_cert = crate::agent::Agent::chain(&*laptop_agent).await.unwrap()[0].clone();
        let cert =
            ndn_security::Certificate::decode(&ndn_packet::Data::decode(laptop_cert).unwrap())
                .unwrap();
        f.bob.service.parts().validator.cert_cache().insert(cert);
        let version = f.w.people["alice"].contexts.len();
        f.told(&[&f.bob]);
        until(900, async || holds(&f.bob, &f.w, version)).await;
        tokio::time::sleep(Duration::from_secs(10)).await;

        let e = put(&f.bob, &q, "/x", "x").await.unwrap_err();
        assert!(is_fell(&e), "recovery write: {e}");
        let path = "/first".parse().unwrap();
        let e = f.bob.service.read(&q, &path).await.unwrap_err();
        assert!(is_fell(&e), "recovery read: {e}");
    }
}

/// SB9: who owns a collection, writes in it or reads it is named with it, on every device that
/// keeps it; nobody else is.
#[tokio::test(start_paused = true)]
async fn lists_names_who_is_in_a_collection() {
    let f = four(Sharing::Shared).await;
    let own = f.laptop.service.create([2; 16], Sharing::Private).await;
    let own = own.unwrap().prefix();
    let lists = async |d: &Dev, who: &str| {
        let (answer, answered) = oneshot::channel();
        let person = f.w.ns(who);
        says(d, Event::Lists { person, answer }).await;
        answered.await.unwrap()
    };
    assert_eq!(lists(&f.laptop, "bob").await, [f.p.prefix()]);
    assert_eq!(lists(&f.bob, "alice").await, [f.p.prefix()]);
    assert!(lists(&f.laptop, "carol").await.is_empty());
    assert!(lists(&f.laptop, "alice").await.contains(&own));
    let (laptop, bob) = (&f.laptop.service, f.w.ns("bob"));
    laptop.let_go(&f.p, &bob, None, None).await.unwrap();
    assert!(lists(&f.laptop, "bob").await.is_empty());
    // Whom the lists name can't be told now, nor who is in one whose rules aren't here yet.
    let kept = f.tablet.kept.clone();
    f.tablet.service.close().await.unwrap();
    kept.agent().locked.store(true, Ordering::SeqCst);
    let tablet = kept.open().await.unwrap();
    assert_eq!(lists(&tablet, "carol").await, [f.p.prefix()]);
    let new = f.bob.create("new", &[]).await.unwrap();
    let nowhere = f.w.ns("dora").append("off");
    laptop.follow(&new, &[], &nowhere).await.unwrap();
    assert_eq!(lists(&f.laptop, "carol").await, [new.prefix()]);
}

/// sr6: a revocation made without this service's help. What the removed phone wrote stands on
/// every device, as alice's; what bob wrote over it stays bob's and older values don't come
/// back; what it removed stays removed; and each thing was written anew once.
#[tokio::test(start_paused = true)]
async fn sr6_what_a_removed_device_wrote_stands() {
    for sharing in [Sharing::Public, Sharing::Shared] {
        let mut f = four(sharing).await;
        let (alice, bob) = (f.w.ns("alice"), f.w.ns("bob"));
        let others = |f: &Four| vec![f.laptop.device(), f.tablet.device()];
        let p = f.p.clone();
        {
            let all = f.all();
            f.writes(&f.bob, "/turns", "bob 1", &all).await;
            f.writes(&f.phone, "/turns", "phone 2", &all).await;
            f.writes(&f.bob, "/turns", "bob 3", &all).await;
            f.writes(&f.phone, "/last", &"long".repeat(1_000), &all)
                .await;
            f.writes(&f.bob, "/gone", "x", &all).await;
            f.writes(&f.phone, "/gone", "", &all).await;
            f.writes(&f.laptop, "/other", "untouched", &all).await;
        }
        hours_pass(1);
        let gone = lost(&f.phone, clock());
        f.revokes(&[&gone], &[]);
        let version = f.w.people["alice"].contexts.len();
        f.told(&[&f.laptop, &f.tablet]);
        for d in [&f.laptop, &f.tablet] {
            until(900, async || holds(d, &f.w, version)).await;
        }
        f.told(&[&f.bob]);
        until(60, async || holds(&f.bob, &f.w, version)).await;
        let stands = |path: &str| match path {
            "/turns" => Some(("bob 3".to_owned(), bob.clone(), 1)),
            "/last" => Some(("long".repeat(1_000), alice.clone(), 1)),
            "/other" => Some(("untouched".to_owned(), alice.clone(), 1)),
            _ => None,
        };
        for d in [&f.laptop, &f.tablet, &f.bob] {
            for path in ["/turns", "/last", "/other", "/gone"] {
                until(900, async || at(d, &p, path).await == stands(path)).await;
            }
        }
        // Once each: the second device found nothing left to do.
        let me = f.bob.service.parts();
        let (mut anew, mut again) = (0, 0);
        for (v, s) in me.policy.versions(&p, None) {
            if !others(&f).contains(&s.device) || v.keyword() != b"obj" {
                continue;
            }
            let wire = me.objects.store().fetch(v.name()).unwrap().unwrap();
            let kind = ndn_object::envelope(&wire).unwrap().kind;
            anew += usize::from(kind == KIND_DATA_MIN);
            again += usize::from(kind == KIND_SAID_AGAIN);
        }
        // `/other`, `/last` and `/gone`; `/turns`.
        assert_eq!((anew, again), (3, 1), "{sharing:?}");
        assert!(alerts(&f.laptop).is_empty());
    }
}

/// sr10: a thief writes on after the phone was lost, and the tablet hears of the loss last. What
/// was written after it stands nowhere, though the tablet had taken it for good.
#[tokio::test(start_paused = true)]
async fn sr10_what_a_thief_wrote_stands_nowhere() {
    let mut f = four(Sharing::Public).await;
    let p = f.p.clone();
    {
        let all = f.all();
        f.writes(&f.phone, "/a", "honest", &all).await;
        f.writes(&f.bob, "/b", "bob's", &all).await;
    }
    hours_pass(1);
    let gone = lost(&f.phone, clock());
    hours_pass(1);
    {
        let all = f.all();
        f.writes(&f.phone, "/a", "a thief's", &all).await;
        f.writes(&f.phone, "/b", "", &all).await;
        f.writes(&f.phone, "/c", "a thief's", &all).await;
    }
    f.revokes(&[&gone], &[]);
    let version = f.w.people["alice"].contexts.len();
    // The tablet is killed on the way, and comes back an hour later.
    let life = Arc::clone(&f.tablet.life);
    f.told(&[&f.tablet]);
    tokio::time::sleep(Duration::from_secs(1)).await;
    life.die_after(0);
    let kept = f.tablet.kept.clone();
    let _ = f.tablet.service.close().await;
    hours_pass(1);
    f.tablet = kept.open().await.unwrap();
    f.told(&[&f.laptop, &f.bob]);
    for d in [&f.laptop, &f.tablet, &f.bob] {
        until(1_800, async || holds(d, &f.w, version)).await;
    }
    let (alice, bob) = (f.w.ns("alice"), f.w.ns("bob"));
    for d in [&f.laptop, &f.tablet, &f.bob] {
        let honest = Some(("honest".to_owned(), alice.clone(), 1));
        until(900, async || at(d, &p, "/a").await == honest).await;
        let bobs = Some(("bob's".to_owned(), bob.clone(), 1));
        until(900, async || at(d, &p, "/b").await == bobs).await;
        assert_eq!(at(d, &p, "/c").await, None);
    }
}

/// sr7, sr3: the version doesn't say since when: nothing is written anew, and the person hears
/// of it. The service is killed at each of its writes while it mends, and in the end all stands.
#[tokio::test(start_paused = true)]
async fn sr7_killed_while_it_mends_it_mends_the_rest() {
    let mut f = four(Sharing::Public).await;
    let p = f.p.clone();
    {
        let all = f.all();
        for i in 0..3 {
            f.writes(&f.phone, &format!("/{i}"), "phone's", &all).await;
        }
    }
    hours_pass(1);
    let gone = lost(&f.phone, clock());
    f.revokes(&[&gone], &[]);
    let version = f.w.people["alice"].contexts.len();
    let kept = f.laptop.kept.clone();
    // The others would give back what it signed anew on an earlier disk.
    for d in f.all() {
        d.service.close().await.unwrap();
    }
    let now = f.w.contexts(EVERYBODY);
    kept.agent().contexts.send_replace(now);
    let mut done = false;
    for n in 0..60 {
        let mut kept = kept.with_disk(kept.backup());
        kept.after_kill = true;
        let life = Arc::<Life>::default();
        // It mends as soon as it is open.
        life.die_after(1_000_000);
        let dev = kept.open_as(&life).await.unwrap();
        life.die_after(n);
        tokio::time::sleep(Duration::from_secs(5)).await;
        done = !life.is_dead();
        dev.killed().await;
        let dev = kept.open().await.unwrap();
        until(900, async || holds(&dev, &f.w, version)).await;
        for i in 0..3 {
            let there = at(&dev, &p, &format!("/{i}")).await;
            let want = Some(("phone's".to_owned(), f.w.ns("alice"), 1));
            assert_eq!(there, want, "after {n}");
        }
        dev.killed().await;
        if done {
            break;
        }
    }
    assert!(done);

    // Without a time.
    let person = f.w.people.get_mut("alice").unwrap();
    person.cuts.clear();
    person.contexts.pop();
    person.cuts.push(RevocationCut::new(gone.key.clone()));
    person.publish();
    let mut kept = kept.with_disk(kept.backup());
    kept.after_kill = true;
    let now = f.w.contexts(EVERYBODY);
    kept.agent().contexts.send_replace(now);
    let dev = kept.open().await.unwrap();
    until(60, async || holds(&dev, &f.w, version)).await;
    // The others still have what the laptop wrote anew in the rounds before, and may give it back:
    // to it that looks as if it had been put back from a backup.
    let there = dev.service.read(&p, &"/0".parse().unwrap()).await.unwrap();
    assert!(there.is_none_or(|k| k.device == f.laptop.device()));
    let mut told = alerts(&dev);
    told.retain(|what| *what != What::Restored);
    assert_eq!(told, [What::Lost { key: gone.key }]);
}

/// sr14: a revocation made without this service's help, where only the tablet is there, which
/// isn't the root device. The rules the phone had changed before it was lost hold on: the
/// collection it alone made stands, whom it let go of the other one stays out though older rules
/// name him; whom it let in after the loss isn't in. The tablet is killed at every fourth of its
/// writes on the way. And while the phone is only suspected nothing is lost: once it isn't any more all
/// is as it was, with nobody there to ask.
#[tokio::test(start_paused = true)]
async fn sr14_rules_a_removed_device_changed_hold_on() {
    let mut f = four(Sharing::Public).await;
    let (alice, bob) = (f.w.ns("alice"), f.w.ns("bob"));
    let (carol, dora) = (f.w.ns("carol"), f.w.ns("dora"));
    let p = f.p.clone();
    let made = f.phone.create("made", std::slice::from_ref(&bob)).await;
    let made = made.unwrap();
    let first = heads(&f.phone, &made).await;
    for d in [&f.tablet, &f.bob] {
        let by = f.phone.device();
        d.service.follow(&made, &first, &by).await.unwrap();
        until(120, async || heads(d, &made).await == first).await;
    }
    put(&f.bob, &made, "/bobs", "bob's").await.unwrap();
    put(&f.phone, &made, "/hers", "phone's").await.unwrap();
    f.phone.let_write(&made, &carol).await.unwrap();
    f.phone.lets_go(&p, &bob).await;
    let who = async |d: &Dev, p: &PolicyId| {
        let policy = &d.service.parts().policy;
        let writers = policy.members(p).await.unwrap().writers;
        writers.into_iter().collect::<BTreeSet<Name>>()
    };
    let honest = [
        (&p, BTreeSet::from([alice.clone()])),
        (
            &made,
            BTreeSet::from([alice.clone(), bob.clone(), carol.clone()]),
        ),
    ];
    let hers = Some(("phone's".to_owned(), alice.clone(), 1));
    let bobs = Some(("bob's".to_owned(), bob.clone(), 1));
    for (p, honest) in &honest {
        until(600, async || who(&f.tablet, p).await == *honest).await;
    }
    until(600, async || at(&f.tablet, &made, "/hers").await == hers).await;
    until(600, async || at(&f.tablet, &made, "/bobs").await == bobs).await;
    hours_pass(1);
    let gone = lost(&f.phone, clock());
    hours_pass(1);
    for p in [&p, &made] {
        f.phone.let_write(p, &dora).await.unwrap();
        until(600, async || who(&f.tablet, p).await.contains(&dora)).await;
    }
    f.revokes(&[&gone], &[]);
    let version = f.w.people["alice"].contexts.len();
    for d in [&f.laptop, &f.phone, &f.bob] {
        d.service.close().await.unwrap();
    }

    let marks = |all: Vec<(Name, u64)>| says(&f.tablet, Event::Marks(all));
    marks(vec![(gone.key.clone(), gone.lost_at)]).await;
    for p in [&p, &made] {
        until(60, async || !who(&f.tablet, p).await.contains(&dora)).await;
    }
    marks(Vec::new()).await;
    for (p, honest) in &honest {
        let all: BTreeSet<Name> = honest.iter().chain([&dora]).cloned().collect();
        until(60, async || who(&f.tablet, p).await == all).await;
    }
    assert_eq!(at(&f.tablet, &made, "/hers").await, hers);

    let now = f.w.contexts(EVERYBODY);
    let kept = f.tablet.killed().await;
    kept.agent().contexts.send_replace(now);
    for n in (0..).step_by(4) {
        let mut kept = kept.with_disk(kept.backup());
        kept.after_kill = true;
        let life = Arc::<Life>::default();
        life.die_after(1_000_000);
        let dev = kept.open_as(&life).await.unwrap();
        life.die_after(n);
        tokio::time::sleep(Duration::from_secs(60)).await;
        let done = !life.is_dead();
        dev.killed().await;
        let dev = kept.open().await.unwrap();
        until(900, async || holds(&dev, &f.w, version)).await;
        for (p, honest) in &honest {
            assert_eq!(who(&dev, p).await, *honest, "after {n}");
        }
        assert_eq!(at(&dev, &made, "/hers").await, hers, "after {n}");
        assert_eq!(at(&dev, &made, "/bobs").await, bobs, "after {n}");
        let (mut told, _) = dev.service.parts().alerts.listen();
        // Carol was added by name in `made` without her trust context ever being held here (W1m).
        told.retain(|a| !matches!(&a.what, What::UnknownMember { person, .. } if *person == carol));
        assert!(told.is_empty(), "after {n}: {told:?}");
        dev.killed().await;
        if done {
            break;
        }
        assert!(n < 100);
    }
}

pub(super) async fn asks(
    d: &Dev,
    lost: Vec<LostKey>,
    new_enc: Option<Bytes>,
) -> Result<Ready, Refused> {
    let (answer, answered) = oneshot::channel();
    let ask = Event::Revoking {
        lost,
        new_enc,
        answer,
    };
    says(d, ask).await;
    answered.await.unwrap()
}

pub(super) async fn says(d: &Dev, event: Event) {
    let tx = d.kept.agent().events.lock().clone().unwrap();
    tx.send(event).await.unwrap();
}

/// sr1: the owner's device makes the collections ready, then the revocation is signed with what
/// it lists: every value stands at once everywhere, and the lists are made for the new key.
#[tokio::test(start_paused = true)]
async fn sr1_a_removal_is_made_ready_first() {
    removal(false).await;
}

/// sr2: the same after it was given up once, and once the service was killed before it heard
/// that: each time everything is as it was, and notices go out.
#[tokio::test(start_paused = true)]
async fn sr2_a_removal_given_up_leaves_nothing() {
    removal(true).await;
}

async fn removal(given_up: bool) {
    let mut f = four(Sharing::Shared).await;
    let p = f.p.clone();
    {
        let all = f.all();
        f.writes(&f.bob, "/turns", "bob 1", &all).await;
        f.writes(&f.phone, "/turns", "phone 2", &all).await;
        f.writes(&f.bob, "/turns", "bob 3", &all).await;
        f.writes(&f.phone, "/last", "phone's", &all).await;
    }
    // The phone made the list there is.
    f.phone.list(&p, &[f.w.ns("bob")]).await.unwrap();
    let theirs = f.phone.lists(&p).await;
    for d in [&f.laptop, &f.tablet, &f.bob] {
        until(600, async || d.lists(&p).await == theirs).await;
    }
    f.writes(&f.bob, "/after", "under the phone's list", &f.all())
        .await;
    hours_pass(1);
    let gone = lost(&f.phone, clock());
    let old = {
        let person = f.w.people.get_mut("alice").unwrap();
        let old = person.enc_key();
        person.change_key(2).await;
        old
    };
    let cert = f.w.people["alice"].enc_cert();
    for d in [&f.laptop, &f.tablet] {
        d.kept.agent().gets_key(&f.w.people["alice"]);
    }

    if given_up {
        gives_up(&mut f, &gone, &cert, &theirs).await;
    }
    let ready = asks(&f.laptop, vec![gone.clone()], Some(cert)).await;
    let ready = ready.unwrap();
    assert!(ready.told.is_empty(), "{:?}", ready.told);
    f.w.people.get_mut("alice").unwrap().revoked.push(old);
    f.revokes(&[&gone], &ready.kept);
    let version = f.w.people["alice"].contexts.len();
    f._online.push(Box::new(f.w.publishes("alice").await));
    says(&f.laptop, Event::Revoked(true)).await;
    f.told(&[&f.laptop]);
    until(5, async || holds(&f.laptop, &f.w, version)).await;
    f.told(&[&f.tablet, &f.bob]);
    let (alice, bob) = (f.w.ns("alice"), f.w.ns("bob"));
    for d in [&f.laptop, &f.tablet, &f.bob] {
        until(900, async || holds(d, &f.w, version)).await;
        for (path, value, by) in [
            ("/turns", "bob 3", &bob),
            ("/last", "phone's", &alice),
            ("/after", "under the phone's list", &bob),
        ] {
            let want = Some((value.to_owned(), by.clone(), 1));
            until(900, async || at(d, &p, path).await == want).await;
        }
    }
    until(300, async || {
        put(&f.bob, &p, "/new", "goes on").await.is_ok()
    })
    .await;
    until(600, async || at(&f.laptop, &p, "/new").await.is_some()).await;
    until(600, async || at(&f.tablet, &p, "/new").await.is_some()).await;
    {
        let me = f.laptop.service.parts();
        assert!(me.ds.get(&crate::store::record("revoking")).is_none());
    }
    // One that is paired now never had the key that opened what is older.
    let new = f.another("new").await;
    for (path, value) in [("/turns", "bob 3"), ("/last", "phone's")] {
        until(1_800, async || {
            at(&new, &p, path).await.is_some_and(|v| v.0 == value)
        })
        .await;
    }
}

/// Somebody has an old backup of the main computer. The next version of her trust context is
/// theirs: it revokes her encryption key, names one of theirs, and her own computer as before as
/// the one that makes it. Nobody of hers gives that key what was shared before it.
#[tokio::test(start_paused = true)]
async fn a_key_named_elsewhere_opens_nothing_older() {
    let mut f = four(Sharing::Shared).await;
    let p = f.p.clone();
    f.writes(&f.laptop, "/a", "before", &f.all()).await;
    hours_pass(1);
    {
        let person = f.w.people.get_mut("alice").unwrap();
        let old = person.enc_key();
        person.change_key(2).await;
        person.revoked.push(old);
        person.publish();
    }
    let version = f.w.people["alice"].contexts.len();
    f._online.push(Box::new(f.w.publishes("alice").await));
    let alice = &f.w.people["alice"];
    for d in [&f.laptop, &f.phone, &f.tablet] {
        d.kept.agent().gets_key(alice);
    }
    f.told(&f.all());
    for d in f.all() {
        until(900, async || holds(d, &f.w, version)).await;
    }
    let thief = f.another("thief").await;
    // The list is made for their key: they read what comes from now on.
    f.writes(&f.laptop, "/b", "after", &[&f.phone, &thief])
        .await;
    tokio::time::sleep(Duration::from_secs(2_400)).await;
    assert_eq!(at(&thief, &p, "/a").await, None);
    assert!(at(&f.phone, &p, "/a").await.is_some());
}

/// sr20: a device that never signed anything in a collection is removed like any other, whether
/// it is asked for by its key's name or by its public key too, before the revocation or after.
#[tokio::test(start_paused = true)]
async fn sr20_a_device_that_wrote_nothing_is_removed() {
    let mut f = four(Sharing::Shared).await;
    let p = f.p.clone();
    f.writes(&f.laptop, "/a", "stays", &[&f.bob]).await;
    let mut gone = lost(&f.phone, clock());
    gone.digest = Some(f.phone.service.parts().objects.key_digest());
    let ready = asks(&f.laptop, vec![gone.clone()], None).await.unwrap();
    assert!(ready.told.is_empty(), "{:?}", ready.told);
    f.revokes(&[&gone], &ready.kept);
    let version = f.w.people["alice"].contexts.len();
    says(&f.laptop, Event::Revoked(true)).await;
    f.told(&[&f.laptop, &f.tablet, &f.bob]);
    for d in [&f.laptop, &f.tablet, &f.bob] {
        until(900, async || holds(d, &f.w, version)).await;
        assert!(alerts(d).is_empty());
        let stands = Some(("stays".to_owned(), f.w.ns("alice"), 1));
        until(60, async || at(d, &p, "/a").await == stands).await;
    }
}

/// sr25: a removed device that is still on says so when something is to be saved, and goes on
/// showing what it has.
#[tokio::test(start_paused = true)]
async fn sr25_a_removed_device_says_that_it_is() {
    let mut f = four(Sharing::Shared).await;
    let p = f.p.clone();
    f.writes(&f.phone, "/a", "phone's", &[&f.phone]).await;
    let gone = lost(&f.phone, clock());
    f.revokes(&[&gone], &[]);
    f.told(&[&f.phone]);
    tokio::time::sleep(Duration::from_secs(5)).await;
    for _ in 0..2 {
        let e = put(&f.phone, &p, "/b", "more").await.unwrap_err();
        assert!(is(&e, NextStep::FixLocal, 202), "{e}");
        let stands = Some(("phone's".to_owned(), f.w.ns("alice"), 1));
        assert_eq!(at(&f.phone, &p, "/a").await, stands);
        let kept = f.phone.kept.clone();
        f.phone.service.close().await.unwrap();
        f.phone = kept.open().await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// A collection that the removed phone made and entered in the person's list stays known: a new
/// device finds it, with what was in it; whether the person's key changes with the removal or not.
#[tokio::test(start_paused = true)]
async fn sr22_what_a_removed_device_made_stays_known() {
    for with_key in [true, false] {
        a_removed_device_made_it(with_key).await;
    }
}

async fn a_removed_device_made_it(with_key: bool) {
    let mut f = four(Sharing::Shared).await;
    let made = f.phone.service.create([7; 16], Sharing::Private).await;
    let made = made.unwrap();
    put(&f.phone, &made, "/a", "phone's").await.unwrap();
    let there = |c: &crate::Collection| c.id == made && c.waiting.is_none();
    for d in [&f.laptop, &f.tablet] {
        until(600, async || d.service.collections().iter().any(there)).await;
        until(600, async || at(d, &made, "/a").await.is_some()).await;
    }
    hours_pass(1);
    let gone = lost(&f.phone, clock());
    let person = f.w.people.get_mut("alice").unwrap();
    let old = person.enc_key();
    if with_key {
        person.change_key(2).await;
    }
    let cert = with_key.then(|| person.enc_cert());
    for d in [&f.laptop, &f.tablet] {
        d.kept.agent().gets_key(&f.w.people["alice"]);
    }
    let ready = asks(&f.laptop, vec![gone.clone()], cert).await;
    let ready = ready.unwrap();
    assert!(ready.told.is_empty(), "{:?}", ready.told);
    if with_key {
        f.w.people.get_mut("alice").unwrap().revoked.push(old);
    }
    f.revokes(&[&gone], &ready.kept);
    let version = f.w.people["alice"].contexts.len();
    says(&f.laptop, Event::Revoked(true)).await;
    f.told(&[&f.laptop, &f.tablet, &f.bob]);
    until(900, async || holds(&f.laptop, &f.w, version)).await;

    let new = f.w.device("alice", "member/new", EVERYBODY).await;
    until(1_800, async || new.service.collections().iter().any(there)).await;
    let stands = Some(("phone's".to_owned(), f.w.ns("alice"), 1));
    until(1_800, async || at(&new, &made, "/a").await == stands).await;
    // Only the laptop had entered this one.
    let shared = |c: &crate::Collection| c.id == f.p && c.waiting.is_none();
    until(1_800, async || new.service.collections().iter().any(shared)).await;
}

/// Nothing stays owed on a device that has everything: one that was told of the rules by another,
/// as each that joins or follows is. So letting somebody go from it warns of no loss, and who may
/// not read is told so.
#[tokio::test(start_paused = true)]
async fn a_device_that_followed_owes_nothing_once_it_has_it_all() {
    let f = four(Sharing::Shared).await;
    f.writes(&f.bob, "/a", "bob's", &f.all()).await;
    tokio::time::sleep(Duration::from_secs(120)).await;
    for d in f.all() {
        let status = d.service.parts().notices.status(&f.p);
        assert_eq!(status.owed, 0, "{}: {status:?}", d.device());
    }
    let bob = f.w.ns("bob");
    let gone = f.tablet.service.let_go(&f.p, &bob, None, None).await;
    assert_eq!(gone.unwrap(), LetGo::Done);
}

/// sr21: a collection that the removed phone made, into which the laptop let bob, and one of the
/// laptop's own. Bob reads and writes on in both at once.
#[tokio::test(start_paused = true)]
async fn sr21_others_read_on_after_a_removal() {
    let mut f = four(Sharing::Shared).await;
    let made = f.phone.service.create([7; 16], Sharing::Shared).await;
    let made = made.unwrap();
    let want = heads(&f.phone, &made).await;
    let by = f.phone.device();
    let laptop = &f.laptop.service;
    laptop.follow(&made, &want, &by).await.unwrap();
    until(120, async || heads(&f.laptop, &made).await == want).await;
    laptop.parts().refresh(&f.w.ns("alice")).await.unwrap();
    let code = laptop.invite(&made, Offer::default()).await.unwrap();
    f.bob.service.join(&code.text).await.unwrap();
    let both = [f.p.clone(), made];
    for p in &both {
        until(600, async || {
            put(&f.phone, p, "/before", "phone's").await.is_ok()
        })
        .await;
        for d in [&f.laptop, &f.bob] {
            until(600, async || at(d, p, "/before").await.is_some()).await;
        }
    }
    hours_pass(1);
    let mut gone = lost(&f.phone, clock());
    gone.digest = Some(f.phone.service.parts().objects.key_digest());
    let person = f.w.people.get_mut("alice").unwrap();
    let old = person.enc_key();
    person.change_key(2).await;
    let cert = person.enc_cert();
    f.laptop.kept.agent().gets_key(&f.w.people["alice"]);
    let ready = asks(&f.laptop, vec![gone.clone()], Some(cert)).await;
    let ready = ready.unwrap();
    assert!(ready.told.is_empty(), "{:?}", ready.told);
    f.w.people.get_mut("alice").unwrap().revoked.push(old);
    f.revokes(&[&gone], &ready.kept);
    let version = f.w.people["alice"].contexts.len();
    f._online.push(Box::new(f.w.publishes("alice").await));
    says(&f.laptop, Event::Revoked(true)).await;
    f.told(&[&f.laptop, &f.bob]);
    for d in [&f.laptop, &f.bob] {
        until(10, async || holds(d, &f.w, version)).await;
    }
    for p in &both {
        for (d, other, path) in [(&f.laptop, &f.bob, "/hers"), (&f.bob, &f.laptop, "/his")] {
            until(10, async || put(d, p, path, "on").await.is_ok()).await;
            let on = async || at(other, p, path).await.is_some_and(|v| v.0 == "on");
            until(10, on).await;
        }
        until(10, async || at(&f.bob, p, "/before").await.is_some()).await;
    }
}

/// by8: a computer that comes after a removal says of a value that alice's laptop said again that
/// it is bob's, as it fetches his version with its value too. Once his phone is revoked as well
/// it is hers, and whoever reads it is told, though what stands is the same.
#[tokio::test(start_paused = true)]
async fn by8_whose_a_value_is_on_a_computer_that_comes_later() {
    let mut f = four(Sharing::Public).await;
    let p = f.p.clone();
    // In pieces, which a version comes without.
    let big = "bob's".repeat(20_000);
    {
        let all = f.all();
        f.writes(&f.bob, "/big", "bob's first", &all).await;
        f.writes(&f.phone, "/big", "phone's", &all).await;
        f.writes(&f.bob, "/big", &big, &all).await;
    }
    hours_pass(1);
    let gone = lost(&f.phone, clock());
    f.revokes(&[&gone], &[]);
    let version = f.w.people["alice"].contexts.len();
    f.told(&[&f.laptop, &f.tablet, &f.bob]);
    for d in [&f.laptop, &f.tablet, &f.bob] {
        until(900, async || holds(d, &f.w, version)).await;
    }
    let (alice, bob) = (f.w.ns("alice"), f.w.ns("bob"));
    let whose =
        async |d: &Dev, who: &Name| at(d, &p, "/big").await == Some((big.clone(), who.clone(), 1));
    until(900, async || whose(&f.laptop, &bob).await).await;

    let new = f.w.device("alice", "admin/new", EVERYBODY).await;
    let want = heads(&f.laptop, &p).await;
    let by = f.laptop.device();
    new.service.follow(&p, &want, &by).await.unwrap();
    until(900, async || whose(&new, &bob).await).await;
    let read = async || {
        let kept = new.service.read(&p, &"/big".parse().unwrap()).await;
        kept.unwrap().unwrap()
    };
    let before = read().await;
    let by = before.said_again_by.as_ref();
    assert!(by.is_some_and(|d| d.has_prefix(&alice)));
    let changes = new.service.parts().feed.changes();
    changes.take();

    let person = f.w.people.get_mut("bob").unwrap();
    let mut cut = RevocationCut::new(f.bob.service.parts().me.key.clone());
    cut.set_lost_at(clock());
    person.cuts.push(cut);
    person.publish();
    f.told(&[&new]);
    until(60, async || whose(&new, &alice).await).await;
    assert_eq!(read().await.heads, before.heads);
    assert_ne!(changes.take(), ndn_policy::Changed::These(Vec::new()));
}

/// sr23: the phone changed the rules after it was lost, and bob saved something by them. Nobody
/// names those rules, so it counts nowhere; the person hears that before the removal is signed.
#[tokio::test(start_paused = true)]
async fn sr23_what_others_wrote_by_a_thiefs_rules_is_told() {
    let f = four(Sharing::Public).await;
    let p = f.p.clone();
    f.writes(&f.bob, "/before", "stays", &[&f.laptop, &f.phone])
        .await;
    hours_pass(1);
    let gone = lost(&f.phone, clock());
    hours_pass(1);
    let me = f.phone.service.parts();
    let (parents, mut body) = me.policy.merge_base(&p).await.unwrap();
    assert_eq!(parents.len(), 1);
    body.writers.push(f.w.ns("dora"));
    body.writers.sort();
    let claim = me.claim(&p).await.unwrap();
    me.policy.change(&claim, &p, body).await.unwrap();
    let theirs = heads(&f.phone, &p).await;
    until(300, async || heads(&f.bob, &p).await == theirs).await;
    f.writes(&f.bob, "/after", "by those rules", &[&f.laptop])
        .await;
    let ready = asks(&f.laptop, vec![gone], None).await.unwrap();
    assert_eq!(ready.told, [Told::OthersLost(1)]);
    assert_eq!(at(&f.laptop, &p, "/after").await, None);
    assert!(at(&f.laptop, &p, "/before").await.is_some());
}

async fn gives_up(f: &mut Four, gone: &LostKey, cert: &Bytes, theirs: &BTreeSet<Name>) {
    let p = f.p.clone();
    let ready = asks(&f.laptop, vec![gone.clone()], Some(cert.clone())).await;
    assert!(!ready.unwrap().kept[0].exact.is_empty());
    let for_the_new_key = f.laptop.lists(&p).await;
    assert_ne!(for_the_new_key, *theirs);
    says(&f.laptop, Event::Revoked(false)).await;
    until(60, async || f.laptop.lists(&p).await != for_the_new_key).await;
    let marks = f.laptop.service.parts();
    until(60, async || {
        let marks = marks.validator.suspect_marks().unwrap();
        marks.suspects().is_empty()
    })
    .await;
    put(&f.laptop, &p, "/more", "x").await.unwrap();

    // Asked again, then the service is killed before it hears that it was given up.
    let ready = asks(&f.laptop, vec![gone.clone()], Some(cert.clone())).await;
    ready.unwrap();
    let kept = f.laptop.kept.clone();
    f.laptop.life.die_after(0);
    let _ = f.laptop.service.close().await;
    f.laptop = kept.open().await.unwrap();
    until(60, async || {
        let marks = f.laptop.service.parts().validator.suspect_marks().unwrap();
        marks.suspects().is_empty()
    })
    .await;
    // Notices go out.
    f.writes(&f.laptop, "/told", "still", &[&f.tablet]).await;
}

/// sr15: the laptop's keyring is locked for hours when the removal comes: nothing can be opened,
/// nor signed. That uses up no try: once it is unlocked everything is mended.
#[tokio::test(start_paused = true)]
async fn sr15_a_locked_keyring_only_delays_it() {
    for signs in [true, false] {
        let mut f = four(Sharing::Shared).await;
        let p = f.p.clone();
        f.writes(&f.phone, "/a", "phone's", &[&f.laptop]).await;
        for d in [&f.phone, &f.tablet, &f.bob] {
            d.service.close().await.unwrap();
        }
        let kept = f.laptop.kept.clone();
        f.laptop.service.close().await.unwrap();
        let agent = kept.agent();
        agent.locked.store(true, Ordering::SeqCst);
        let locked = Refused {
            reason: Reason::new(NextStep::FixLocal, 6),
            why: "sign-failed: unlock your keyring, then retry".into(),
            retry_after_ms: None,
        };
        *agent.signs_not.lock() = (!signs).then_some(locked);
        f.laptop = kept.open().await.unwrap();
        hours_pass(1);
        let gone = lost(&f.phone, clock());
        f.revokes(&[&gone], &[]);
        let version = f.w.people["alice"].contexts.len();
        f.told(&[&f.laptop]);
        // Ten tries are over after three quarters of an hour.
        tokio::time::sleep(Duration::from_secs(3 * 3_600)).await;
        assert!(!holds(&f.laptop, &f.w, version));
        assert!(alerts(&f.laptop).is_empty());
        agent.locked.store(false, Ordering::SeqCst);
        *agent.signs_not.lock() = None;
        until(900, async || holds(&f.laptop, &f.w, version)).await;
        let stands = Some(("phone's".to_owned(), f.w.ns("alice"), 1));
        assert_eq!(at(&f.laptop, &p, "/a").await, stands);
        assert!(alerts(&f.laptop).is_empty());
    }
}

/// sr19: the phone announced things and gives nobody their values. All of them together hold its
/// removal up for ten seconds, not each for itself; what another device has is still fetched.
#[tokio::test(start_paused = true)]
async fn sr19_the_lost_device_cannot_delay_its_removal() {
    let four = four(Sharing::Public).await;
    let (w, p) = (four.w, four.p);
    let (phone, tablet, _bob, _online) = (four.phone, four.tablet, four.bob, four._online);
    let there = Some(("tablet's".to_owned(), w.ns("alice"), 1));
    put(&tablet, &p, "/there", "tablet's").await.unwrap();
    until(600, async || at(&four.laptop, &p, "/there").await == there).await;
    let laptop = four.laptop.killed().await;
    let large = "large".repeat(4_000);
    let good = Some((large.clone(), w.ns("alice"), 1));
    put(&phone, &p, "/good", &large).await.unwrap();
    until(600, async || at(&tablet, &p, "/good").await == good).await;
    let store = |d: &Dev, v: &Name| d.service.parts().objects.store().fetch(v).unwrap();
    let mut announced = Vec::new();
    for i in 0..12 {
        let v = phone.put(&p, &format!("/{i}"), &[], &large).await.unwrap();
        announced.push(store(&phone, v.name()).unwrap());
    }
    let mut gone = lost(&phone, 0);
    phone.killed().await;
    let laptop = &laptop.open().await.unwrap();
    until(900, async || {
        let policy = &laptop.service.parts().policy;
        policy.held_data(&p).await.is_ok_and(|all| all.len() > 1)
    })
    .await;
    for wire in announced {
        laptop.service.parts().policy.admit(wire).await.unwrap();
    }
    // The person knows of no time.
    hours_pass(1);
    gone.lost_at = clock();
    let asked = tokio::time::Instant::now();
    let ready = asks(laptop, vec![gone], None).await.unwrap();
    assert!(
        asked.elapsed() < Duration::from_secs(25),
        "{:?}",
        asked.elapsed()
    );
    assert_eq!(ready.told, [Told::ThingsLost(12)]);
    let text = ready.told[0].to_string();
    assert!(text.starts_with("12 things"), "{text}");
    assert_eq!(at(laptop, &p, "/good").await, good);
    let by = laptop.service.read(&p, &"/good".parse().unwrap()).await;
    assert_eq!(by.unwrap().unwrap().device, laptop.device());
}

/// The names of `key`'s versions noted by `d`.
fn noted(d: &Dev, key: &Name) -> usize {
    let me = d.service.parts();
    let marks = me.validator.suspect_marks().unwrap();
    let bound = RecordBound {
        held_before_ms: Some(u64::MAX),
    };
    let all = marks.cut_candidates(key, bound).unwrap();
    all.iter()
        .filter(|c| c.full_name.to_string().contains("keyword=obj"))
        .count()
}

/// sr16: the note of a version goes once another one, noted long ago, replaced it; one that a
/// removal may ask for stays; and all of a device's go once it is removed.
#[tokio::test(start_paused = true)]
async fn sr16_what_no_removal_asks_for_is_noted_no_more() {
    let mut f = four(Sharing::Public).await;
    let p = f.p.clone();
    let phone = f.phone.service.parts().me.key.clone();
    {
        let all = f.all();
        for i in 0..4 {
            f.writes(&f.phone, "/a", &format!("{i}"), &all).await;
        }
    }
    hours_pass(100 * 24);
    f.writes(&f.phone, "/a", "a thief's", &f.all()).await;
    assert_eq!(noted(&f.laptop, &phone), 5);
    let kept = f.laptop.kept.clone();
    f.laptop.service.close().await.unwrap();
    f.laptop = kept.open().await.unwrap();
    // The first three lie beneath the fourth. The fourth lies beneath the thief's, of now.
    until(60, async || noted(&f.laptop, &phone) == 2).await;
    let mut gone = lost(&f.phone, clock());
    gone.lost_at -= 3_600_000;
    f.revokes(&[&gone], &[]);
    let version = f.w.people["alice"].contexts.len();
    f.told(&[&f.laptop]);
    until(900, async || holds(&f.laptop, &f.w, version)).await;
    let last = Some(("3".to_owned(), f.w.ns("alice"), 1));
    assert_eq!(at(&f.laptop, &p, "/a").await, last);
    until(60, async || noted(&f.laptop, &phone) == 0).await;
}

/// sr16: no more can be noted of a device that wrote without end: a person hears of it, until
/// what is old enough went.
#[tokio::test(start_paused = true)]
async fn sr16_a_full_note_is_told() {
    let f = four(Sharing::Public).await;
    let phone = f.phone.service.parts().me.key.clone();
    let kept = f.laptop.killed().await;
    let digest = [7; 32];
    let disk = kept.disk();
    for seq in 0..70_000_u64 {
        let rec = FirstVerified {
            name: "/alice/32=obj/gone"
                .parse::<Name>()
                .unwrap()
                .append_version(seq),
            implicit_digest: digest,
            signed_digest: digest,
            key_digest: digest,
            at_ms: clock(),
            seq: seq + 10_000,
        };
        let mut wire = phone.encode_to_tlv().to_vec();
        wire.extend(suspect_codec::encode_record(&rec));
        let at = crate::store::record("seen").append(rec.seq.to_be_bytes());
        disk.insert(at, wire.into());
    }
    disk.sync().unwrap();
    let began = std::time::Instant::now();
    let laptop = kept.open().await.unwrap();
    println!("opened with 70,000 records in {:?}", began.elapsed());
    until(1_300, async || alerts(&laptop) == [What::Unrecorded]).await;
    hours_pass(25);
    until(1_300, async || alerts(&laptop).is_empty()).await;
    put(&f.phone, &f.p, "/a", "noted again").await.unwrap();
    until(600, async || noted(&laptop, &phone) == 1).await;
}

/// sr17: the agent said that the revocation was signed, and it never comes: after a while all is
/// as it was, with the service still running. When it does come, it is one made elsewhere.
#[tokio::test(start_paused = true)]
async fn sr17_a_revocation_that_never_comes_ends_by_itself() {
    let mut f = four(Sharing::Public).await;
    let p = f.p.clone();
    f.writes(&f.phone, "/a", "phone's", &f.all()).await;
    hours_pass(1);
    let gone = lost(&f.phone, clock());
    asks(&f.laptop, vec![gone.clone()], None).await.unwrap();
    says(&f.laptop, Event::Revoked(true)).await;
    let me = f.laptop.service.parts();
    let marks = || me.validator.suspect_marks().unwrap().suspects();
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert_eq!(marks().len(), 1, "it may still come");
    until(1_500, async || marks().is_empty()).await;
    f.revokes(&[&gone], &[]);
    let version = f.w.people["alice"].contexts.len();
    f.told(&[&f.laptop]);
    until(900, async || holds(&f.laptop, &f.w, version)).await;
    let stands = Some(("phone's".to_owned(), f.w.ns("alice"), 1));
    assert_eq!(at(&f.laptop, &p, "/a").await, stands);
}

/// sr18: what a member announces and never gives, and what can't be signed anew because this
/// device's key is broken, hold the removal up for so long and no longer: the others are waited for once, and
/// for what they owe in the own collections alone; after ten tries it is taken as it is, and the
/// person hears what is lost.
#[tokio::test(start_paused = true)]
async fn sr18_a_removal_that_cannot_be_mended_is_taken_in_the_end() {
    let mut f = four(Sharing::Shared).await;
    let p = f.p.clone();
    f.writes(&f.phone, "/a", "phone's", &[&f.laptop]).await;
    let q = f.bob.create("bobs", &[f.w.ns("alice")]).await.unwrap();
    let (first, by) = (heads(&f.bob, &q).await, f.bob.device());
    f.laptop.service.follow(&q, &first, &by).await.unwrap();
    until(120, async || heads(&f.laptop, &q).await == first).await;
    let never = f.bob.put(&q, "/never", &[], "x").await.unwrap();
    let ready = f.laptop.service.parts().policy.policy_heads(&p).await;
    let some = KeptOfKey {
        key: f.phone.service.parts().me.key.clone(),
        digest: f.phone.service.parts().me.public,
        exact: vec![
            ready.unwrap()[0]
                .name()
                .clone()
                .append_implicit_digest([1; 32]),
        ],
    };
    let bobs = f.bob.kept.clone();
    f.bob.life.die_after(0);
    let _ = f.bob.service.close().await;
    drop(bobs);
    let want = [never.name().clone()];
    f.laptop.service.follow(&q, &want, &by).await.unwrap();
    let owes = |d: &Dev, p: &PolicyId| d.service.parts().notices.status(p).owed > 0;
    until(60, async || owes(&f.laptop, &q)).await;

    let kept = f.laptop.kept.clone();
    f.laptop.service.close().await.unwrap();
    f.laptop = kept.open().await.unwrap();
    f.laptop.service.follow(&q, &want, &by).await.unwrap();
    until(60, async || owes(&f.laptop, &q)).await;
    *kept.agent().signs_not.lock() = Some(Refused {
        reason: Reason::new(NextStep::FixLocal, 2),
        why: "this device's key can't be used".into(),
        retry_after_ms: None,
    });
    hours_pass(1);
    let gone = lost(&f.phone, clock());
    f.revokes(&[&gone], &[some]);
    let version = f.w.people["alice"].contexts.len();
    let began = tokio::time::Instant::now();
    f.told(&[&f.laptop]);
    until(3 * 3_600, async || holds(&f.laptop, &f.w, version)).await;
    let took = began.elapsed();
    // The pauses after nine tries are half an hour, and one turn.
    let minutes = took.as_secs() / 60;
    assert!((30..40).contains(&minutes), "{took:?}");
    assert_eq!(alerts(&f.laptop), [What::Lost { key: gone.key }]);
}

/// V6, V9: more keys than one run takes; and a key that wrote is not ended.
#[tokio::test(start_paused = true)]
async fn sr5_too_many_at_once_and_a_key_that_wrote() {
    let f = four(Sharing::Public).await;
    put(&f.phone, &f.p, "/a", "x").await.unwrap();
    until(600, async || at(&f.laptop, &f.p, "/a").await.is_some()).await;
    let e = asks(&f.laptop, vec![lost(&f.phone, clock()); 17], None).await;
    assert!(is(&e.unwrap_err(), NextStep::FixRequest, 203));
    says(&f.laptop, Event::Revoked(false)).await;
    let wrote = async |d: &Dev| {
        let (answer, answered) = oneshot::channel();
        let key = d.service.parts().me.key.clone();
        says(&f.laptop, Event::Wrote { key, answer }).await;
        answered.await.unwrap()
    };
    assert!(wrote(&f.phone).await);
    assert!(!wrote(&f.tablet).await);
}

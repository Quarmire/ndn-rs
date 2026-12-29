//! The person lost their computer, which made their trust context and their collections, and set
//! up a new, empty one with their recovery kit.

use std::time::Duration;

use ndn_packet::Name;
use ndn_policy::PolicyId;
use ndn_refusal::{NextStep, Reason};
use ndn_security::RevocationCut;

use super::heads;
use super::revoke::{Four, alerts, at, four, put};
use super::world::{Dev, clock, hours_pass, until};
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

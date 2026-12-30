//! jj1–jj9: joining, against the inviting side, over the simulated network in paused time.

use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use ndn_access::Admission;
use ndn_packet::{Data, Name};
use ndn_pair_code::{Contact, ShortCode};
use ndn_policy::{PolicyId, Verdict};
use ndn_refusal::NextStep::{
    AskInviter, AskOwner, FixLocal, FixRequest, RetryLater, UseOtherDevice,
};
use ndn_refusal::{Reason, Refused};
use ndn_surface::Surfaced;
use tokio::time::Instant;

use super::assert_reason;
use super::invite::beside;
use super::people::{Key, Person, n};
use super::world::*;
use crate::credentials::Opened;
use crate::join::{check, read as opens};
use crate::keys::CodeKeys;
use crate::wire::{Answer, decode_answer, encode_answer};
use crate::{Code, CodeState, Offer, Role, Stands};

async fn code(dev: &Dev, p: &PolicyId) -> Code {
    dev.joins.invite(p, Offer::default()).await.unwrap()
}

fn read() -> Offer {
    Offer {
        role: Role::Read,
        ..Offer::default()
    }
}

/// The records of joins of `dev`.
fn records(dev: &Dev) -> usize {
    dev.kept.disks[3].under(&n("/localhost/ndn-join/in")).len()
}

fn asks(dev: &Dev) -> usize {
    dev.hub.introductions(&dev.name()).len()
}

fn busy() -> Refused {
    Refused {
        reason: Reason::new(RetryLater, 9),
        why: "busy".into(),
        retry_after_ms: None,
    }
}

/// The moment `join` returns, the links of both sides know who came in: each may ask the other
/// what proves them. It waits for either side that is slow to look.
#[tokio::test(start_paused = true)]
async fn jj9_the_links_know_whoever_joined_at_once() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let folder = p.prefix();
    for (person, device, role, inviter_is_slow) in [
        ("bob", "phone", Offer::default(), false),
        ("carol", "d", read(), true),
    ] {
        let dev = w.device(person, device).await;
        let made = laptop.joins.invite(&p, role.clone()).await.unwrap();
        let mut join = pin!(dev.joins.join(&made.text));
        let slow = if inviter_is_slow {
            laptop.joins.inner.settling.lock().await
        } else {
            // Theirs looks once before it follows; held up right after that look.
            let first = dev.joins.inner.settling.lock().await;
            let looks = tokio::time::timeout(Duration::from_secs(5), &mut join).await;
            assert!(looks.is_err() && records(&dev) == 1);
            let mut next = pin!(dev.joins.inner.settling.lock());
            let queued = tokio::time::timeout(Duration::ZERO, &mut next).await;
            assert!(queued.is_err());
            drop(first);
            tokio::select! {
                biased;
                g = &mut next => g,
                r = &mut join => panic!("{person} is in before a look: {r:?}"),
            }
        };
        let early = tokio::time::timeout(Duration::from_secs(20), &mut join).await;
        assert!(early.is_err(), "{person}: back before a link knows of it");
        drop(slow);
        join.await.unwrap();
        let who = n(&format!("/{person}"));
        let context = n(&format!("/{person}/32=trust-context/32=metadata"));
        for d in [&dev, &laptop] {
            let s = d.joins.surface();
            let c = s.collection(&folder).unwrap();
            assert!(c.readers.contains(&who), "{} of {who}: {c:?}", d.name());
            assert_eq!(c.writers.contains(&who), role.role == Role::Write);
            assert!(s.peer_may_ask(&folder, &context), "{}", d.name());
            assert!(s.grant_carries(&folder, &context), "{}", d.name());
        }
    }
}

/// Links in another process hear of it later than this one knows: nobody is in before they do,
/// at either end. Links that never do hold up the inviter's answer for a while, and the join as
/// long as it waits for anything.
#[tokio::test(start_paused = true)]
async fn jj9_links_told_by_another_task_know_whoever_joined_too() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let phone = w.device("bob", "phone").await;
    let made = laptop.joins.invite(&p, read()).await.unwrap();
    let mut join = pin!(phone.joins.join(&made.text));
    let soon = Duration::from_secs(5);
    laptop.told(|t| t.links_wait = true);
    assert!(tokio::time::timeout(soon, &mut join).await.is_err());
    assert_eq!(
        records(&phone),
        0,
        "answered before the inviter's links knew"
    );
    phone.told(|t| t.links_wait = true);
    laptop.told(|t| t.links_wait = false);
    assert!(tokio::time::timeout(soon, &mut join).await.is_err());
    assert_eq!(records(&phone), 1);
    phone.told(|t| t.links_wait = false);
    join.await.unwrap();

    let carol = w.device("carol", "d").await;
    for d in [&laptop, &carol] {
        d.told(|t| t.links_wait = true);
    }
    let made = laptop.joins.invite(&p, read()).await.unwrap();
    let e = carol.joins.join(&made.text).await.unwrap_err();
    assert_eq!(e.reason.next(), ndn_refusal::NextStep::RetryLater, "{e:?}");
    assert_eq!(records(&carol), 1, "the inviter answered all the same");
    carol.told(|t| t.links_wait = false);
    carol.joins.join(&made.text).await.unwrap();
}

/// Bob joined sealed and plain collections, to write and to read, and each can do what his role
/// says the moment `join` returns.
#[tokio::test(start_paused = true)]
async fn jj_whoever_joined_writes_or_reads_at_once() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let before = laptop.write(&p, "before").await.unwrap();
    let phone = w.device("bob", "phone").await;
    let made = code(&laptop, &p).await;
    let j = phone.joins.join(&made.text).await.unwrap();
    assert_eq!((j.collection.clone(), j.role), (p.clone(), Role::Write));
    assert_eq!(j.inviter, n("/alice"));
    let v = phone.write(&p, "hello").await.unwrap();
    assert_eq!(phone.policy.judge(&v).await, Verdict::Valid);
    until("Alice reads it", Duration::from_secs(30), async || {
        laptop.access.open_value(&v).await == Ok(ndn_access::Opened::Value("hello".into()))
    })
    .await;
    until(
        "Bob reads what was there",
        Duration::from_secs(30),
        async || {
            phone.access.open_value(&before).await == Ok(ndn_access::Opened::Value("before".into()))
        },
    )
    .await;
    let [entry] = &phone.joins.joined()[..] else {
        panic!("one");
    };
    assert_eq!((&entry.joined, &entry.waiting), (&j, &None));
    let laptop_key = laptop.kept.key.digest();
    let g = phone.told(|t| t.grants.last().cloned()).unwrap();
    assert_eq!((g.key, g.person, g.write), (laptop_key, n("/alice"), true));
    assert_eq!(phone.told(|t| t.released.clone()), [laptop.name()]);

    let carol = w.device("carol", "d").await;
    let made = laptop.joins.invite(&p, read()).await.unwrap();
    let j = carol.joins.join(&made.text).await.unwrap();
    assert_eq!(j.role, Role::Read);
    assert_eq!(carol.readers(&p).await, [n("/bob"), n("/carol")]);
    until(
        "what she writes doesn't count",
        Duration::from_secs(30),
        async || {
            let Ok(v) = carol.write(&p, "no").await else {
                return false;
            };
            matches!(carol.policy.judge(&v).await, Verdict::Refused(_))
        },
    )
    .await;

    let plain = laptop.plain("notes", &[]).await;
    let erin = w.device("erin", "d").await;
    // By a relay, which the ask names as its way.
    let made = code(&laptop, &plain).await;
    let mut relayed = ShortCode::parse(&made.text, true).unwrap();
    relayed.contact = Some(Contact::Relay(n("/alice/node/relay")));
    erin.joins.join(&relayed.encode().unwrap()).await.unwrap();
    assert_eq!(erin.told(|t| t.reached.clone()), [(laptop.name(), None)]);
    erin.write(&plain, "hi").await.unwrap();
    assert_eq!(laptop.writers(&plain).await, [w.ns("erin")]);
}

/// A new code after a recovery that this device can check: nobody is asked anything, whoever
/// of the two types it.
#[tokio::test(start_paused = true)]
async fn wy13_who_recovered_is_known_again_by_a_code() {
    let mut w = World::new().await;
    let kit = Key::new(n("/alice/KEY/kit"));
    w.publish("alice", |a| a.kit = Some(kit.clone()));
    let (phone, his) = (
        w.device("bob", "phone").await,
        w.device("bob", "laptop").await,
    );
    for dev in [&phone, &his] {
        take_in(&dev.kept.keyring, &w.p("alice").contexts).await;
    }
    w.recovers("alice", kit).await;

    let (laptop, p) = w.alice().await;
    let made = code(&laptop, &p).await;
    phone.joins.join(&made.text).await.unwrap();
    let theirs = his.sealed("notes", &[]).await;
    let tablet = w.device("alice", "tablet").await;
    let made = code(&his, &theirs).await;
    tablet.joins.join(&made.text).await.unwrap();
    for dev in [&phone, &his] {
        assert!(dev.told(|t| t.questions.is_empty()));
        assert_eq!(dev.kept.keyring.version_of(&w.ns("alice")), Some(4));
    }
    // The person said by typing it who she is; nobody did where she typed his.
    assert_eq!(phone.told(|t| t.typed.clone()), [w.ns("alice")]);
    assert!(his.told(|t| t.typed.is_empty()));
}

/// One that the old root alone made leads to a question, once a code of theirs is typed here,
/// before anybody hears who asks. Nothing changes until the person says yes. By a code of this
/// device's own nobody is asked.
#[tokio::test(start_paused = true)]
async fn wy13_a_line_that_doesn_t_follow_asks_the_person() {
    let mut w = World::new().await;
    let (phone, his) = (
        w.device("bob", "phone").await,
        w.device("bob", "laptop").await,
    );
    for dev in [&phone, &his] {
        take_in(&dev.kept.keyring, &w.p("alice").contexts).await;
    }
    let old = w.p("alice").root.clone();
    w.recovers("alice", old).await;
    let alice = w.ns("alice");

    let (laptop, p) = w.alice().await;
    let made = code(&laptop, &p).await;
    for asked in 1..=2 {
        let e = assert_reason(phone.joins.join(&made.text).await, AskOwner, 161);
        assert!(e.why.contains("another key"), "{}", e.why);
        let questions = phone.told(|t| t.questions.clone());
        assert_eq!(questions.len(), asked);
        let (from, line) = &questions[0];
        assert_eq!((&from.person, &from.device), (&alice, &laptop.name()));
        assert_eq!((line.version, line.stands), (3, Stands::Apart));
        assert_eq!(line.anchor, w.p("alice").root.digest());
        assert_eq!((asks(&phone), phone.told(|t| t.adopted.len())), (0, 0));
        assert_eq!(phone.kept.keyring.version_of(&alice), Some(1));
    }
    // They said yes.
    phone.kept.keyring.forget(&alice);
    take_in(&phone.kept.keyring, &w.p("alice").contexts).await;
    phone.joins.join(&made.text).await.unwrap();

    let theirs = his.sealed("notes", &[]).await;
    let tablet = w.device("alice", "tablet").await;
    let made = code(&his, &theirs).await;
    let e = assert_reason(tablet.joins.join(&made.text).await, FixRequest, 163);
    assert!(e.why.contains("make a code of yours"), "{}", e.why);
    let waiting = his.joins.codes()[0].waiting.clone().unwrap();
    assert!(waiting.why.contains("type it here"), "{}", waiting.why);
    assert!(his.told(|t| t.questions.is_empty()));
    assert_eq!(his.kept.keyring.version_of(&alice), Some(1));
    assert_eq!(his.joins.codes()[0].state, CodeState::Open);
}

/// A recovery takes two versions: a kit signs the first, the new root the second. A code made with
/// the first alone names the kit, and is as good once the second is there, whatever was heard.
#[tokio::test(start_paused = true)]
async fn wy13_a_code_from_the_middle_of_a_recovery_works_after_it() {
    for heard in [false, true] {
        let mut w = World::new().await;
        let kit = Key::new(w.ns("alice").append("KEY").append("kit"));
        let listed = kit.clone();
        w.publish("alice", |p| p.kit = Some(listed));
        let phone = w.device("bob", "phone").await;
        let keyring = &phone.kept.keyring;
        take_in(keyring, &w.p("alice").contexts).await;
        w.recovers("alice", kit).await;
        let last = w.people.get_mut("alice").unwrap().contexts.pop().unwrap();
        w.hub.publish(w.p("alice"));
        let (laptop, p) = w.alice().await;
        let made = code(&laptop, &p).await;
        if heard {
            take_in(keyring, &w.p("alice").contexts).await;
        }
        w.people.get_mut("alice").unwrap().contexts.push(last);
        let alice = w.p("alice");
        w.hub.publish(alice);
        take_in(&laptop.kept.keyring, &alice.contexts).await;
        *laptop.host.shows.lock() = Some(crate::Anchor {
            context: alice.contexts.last().unwrap().clone(),
            lineage: alice.lineage(),
        });
        phone.joins.join(&made.text).await.unwrap();
        assert!(phone.told(|t| t.questions.is_empty()));
    }
}

/// Who holds nothing of hers can't tell what the kit signed last from what it signed before a
/// root was stolen, so such a code is no good to him, and he is told to ask for a new one.
#[tokio::test(start_paused = true)]
async fn wy13_a_code_from_the_middle_is_no_good_to_who_holds_nothing_of_hers() {
    let mut w = World::new().await;
    let kit = Key::new(w.ns("alice").append("KEY").append("kit"));
    let listed = kit.clone();
    w.publish("alice", |p| p.kit = Some(listed));
    let phone = w.device("bob", "phone").await;
    w.recovers("alice", kit.clone()).await;
    let (laptop, p) = w.alice().await;
    let mut c = ShortCode::parse(&code(&laptop, &p).await.text, true).unwrap();
    c.fingerprint = kit.digest().to_vec();
    let refused = phone.joins.join(&c.encode().unwrap()).await.unwrap_err();
    assert!(
        refused.to_string().contains("ask for a new one"),
        "{refused}"
    );
    assert_reason(Err::<(), _>(refused), AskInviter, 163);
    assert!(phone.told(|t| t.adopted.is_empty()));
}

/// A kit that the root alone added, as who has a stolen device can, stands for nobody: a code that
/// names it is refused also where her real line is held here.
#[tokio::test(start_paused = true)]
async fn wy13_a_code_that_names_a_kit_that_doesn_t_count_is_refused() {
    let mut w = World::new().await;
    let key = |id: &str, w: &World| Key::new(w.ns("alice").append("KEY").append(id));
    let (first, added) = (key("first", &w), key("added", &w));
    w.publish("alice", |p| p.kit = Some(first));
    let phone = w.device("bob", "phone").await;
    let (alice, keyring) = (w.ns("alice"), &phone.kept.keyring);
    take_in(keyring, &w.p("alice").contexts).await;
    let listed = added.clone();
    w.publish("alice", |p| p.kit = Some(listed));
    let held = keyring.held(&alice).unwrap();
    let next = Data::decode(w.p("alice").contexts[2].clone()).unwrap();
    let (next, _) = ndn_cert::open_context_update(&held, &next).await.unwrap();
    keyring.adopt_update_from(&held, Arc::new(next)).unwrap();
    let (laptop, p) = w.alice().await;
    let mut c = ShortCode::parse(&code(&laptop, &p).await.text, true).unwrap();
    c.fingerprint = added.digest().to_vec();
    let text = c.encode().unwrap();
    assert_reason(phone.joins.join(&text).await, AskInviter, 164);
    assert_eq!(asks(&phone), 0);
}

/// A code that names a kit, by which the last version was signed, says nothing of who recovered
/// with it. Where the kit counts, what it did is followed; where the root alone added it, as
/// who has a stolen device can, the person is asked, and hears which app brought the code.
#[tokio::test(start_paused = true)]
async fn wy13_a_code_that_names_a_kit_is_no_known_one() {
    for counts in [true, false] {
        let mut w = World::new().await;
        let phone = w.device("bob", "phone").await;
        let (alice, keyring) = (w.ns("alice"), &phone.kept.keyring);
        let key = |id: &str| Key::new(alice.clone().append("KEY").append(id));
        // The first kit there is counts, whoever adds it.
        w.publish("alice", |p| p.kit = Some(key("first")));
        take_in(keyring, &w.p("alice").contexts).await;
        let kit = key("kit");
        let listed = kit.clone();
        w.publish("alice", |p| p.kit = Some(listed));
        if counts {
            keyring.forget(&alice);
            take_in(keyring, &w.p("alice").contexts).await;
        } else {
            let held = keyring.held(&alice).unwrap();
            let next = Data::decode(w.p("alice").contexts[2].clone()).unwrap();
            let (next, _) = ndn_cert::open_context_update(&held, &next).await.unwrap();
            keyring.adopt_update_from(&held, Arc::new(next)).unwrap();
        }
        w.recovers("alice", kit.clone()).await;
        // The last one by the kit too.
        w.publish("alice", |p| {
            p.contexts.pop();
            p.by = Some(kit);
        });
        let (laptop, p) = w.alice().await;
        let made = code(&laptop, &p).await;
        let done = phone.joins.join_for(&made.text, Some("org.notes")).await;
        let questions = phone.told(|t| t.questions.clone());
        if counts {
            done.unwrap();
            assert!(questions.is_empty());
        } else {
            assert_reason(done, AskOwner, 161);
            assert_eq!(questions[0].0.app.as_deref(), Some("org.notes"));
            assert_eq!(phone.kept.keyring.version_of(&alice), Some(3));
        }
    }
}

/// The code of somebody who shows the person's real line: the last of it isn't his.
#[tokio::test(start_paused = true)]
async fn wy13_a_real_line_beside_another_s_code_is_refused() {
    let mut w = World::new().await;
    let phone = w.device("bob", "phone").await;
    take_in(&phone.kept.keyring, &w.p("alice").contexts).await;
    let (laptop, p) = w.alice().await;
    let made = code(&laptop, &p).await;
    let mut false_one = ShortCode::parse(&made.text, true).unwrap();
    false_one.fingerprint = w.p("mallory").root.digest().to_vec();
    let false_one = false_one.encode().unwrap();
    let old = w.p("alice").root.clone();
    for _ in 0..2 {
        assert_reason(phone.joins.join(&false_one).await, AskInviter, 164);
        assert!(phone.told(|t| t.questions.is_empty()) && asks(&phone) == 0);
        // Also where her line doesn't follow.
        w.recovers("alice", old.clone()).await;
    }
}

#[tokio::test(start_paused = true)]
async fn jj1_nothing_is_sent_for_a_code_that_can_t_be_joined_by() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let made = code(&laptop, &p).await;
    let phone = w.device("bob", "phone").await;
    let quiet = |dev: &Dev| {
        assert_eq!(asks(dev), 0);
        assert!(dev.told(|t| t.reached.is_empty() && t.released.is_empty()));
        assert!(dev.told(|t| t.adopted.is_empty()));
    };
    let half = &made.text[..made.text.len() - 8];
    let swapped = made.text.replace("7:4433", "8:4433");
    for bad in ["", "hello", half, &swapped] {
        assert_reason(phone.joins.join(bad).await, FixRequest, 160);
    }
    let parsed = ShortCode::parse(&made.text, true).unwrap();
    let of = |device: Name| {
        let mut c = parsed.clone();
        c.device = device;
        c.encode().unwrap()
    };
    for host in ["/localhost/nfd", "/localhop/x"] {
        assert_reason(phone.joins.join(&of(n(host))).await, FixRequest, 160);
    }
    for own in ["/bob/member/laptop", "/bob/member/phone"] {
        assert_reason(phone.joins.join(&of(n(own))).await, FixRequest, 161);
    }
    quiet(&phone);
    // Somebody else's Erin is known here: this device's person is asked, and she isn't.
    let erin = w.device("erin", "d").await;
    let theirs = erin.plain("notes", &[]).await;
    let hers = code(&erin, &theirs).await;
    let other = Person::posing("/erin", &["member/d"]).await;
    take_in(&phone.kept.keyring, &other.contexts).await;
    let e = assert_reason(phone.joins.join(&hers.text).await, AskOwner, 161);
    assert!(e.why.contains("/erin"), "{}", e.why);
    assert_eq!((asks(&phone), phone.told(|t| t.questions.len())), (0, 1));

    let tv = w.device("bob", "tv").await;
    assert_reason(tv.joins.join(&made.text).await, UseOtherDevice, 160);
    quiet(&tv);
    // A device without its person's encryption key could be let in and never read.
    let mut kept = w.keeps("carol", "d").await;
    kept.forget_secrets();
    let carol = Dev::open(&w.hub, kept, 1, config()).await.unwrap();
    let cert = w.p("carol").enc[0].2.clone();
    assert_reason(carol.joins.join(&made.text).await, RetryLater, 2);
    carol.objects.store().insert(cert).unwrap();
    assert_reason(carol.joins.join(&made.text).await, RetryLater, 2);
    quiet(&carol);
    let dave = w.device("dave", "d").await;
    *dave.host.shows.lock() = None;
    assert_reason(dave.joins.join(&made.text).await, FixLocal, 161);
    quiet(&dave);
    assert_eq!(laptop.joins.codes()[0].state, CodeState::Open);
}

/// Her own answer, with certificates of her making for his key and a newer one of hers.
#[tokio::test(start_paused = true)]
async fn jj2_a_forged_certificate_among_the_real_ones() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let made = code(&laptop, &p).await;
    let phone = w.device("bob", "phone").await;
    let own = phone.kept.key.clone();
    let alice = w.p("alice");
    let hers = alice.device("laptop").clone();
    let real = super::people::cert(&alice.shows("laptop")[1]).name;
    let extra = super::invite::forged(alice, "laptop", &own).await;
    let c = ShortCode::parse(&made.text, true).unwrap();
    let keys = CodeKeys::new(&c.secret, &c.device);
    w.hub.bend(move |name, wire| {
        let data = Data::decode(wire).unwrap();
        let sealed = decode_answer(data.content().unwrap()).unwrap();
        let mut yes = Answer::decode(keys.open_answer(&sealed, name).unwrap()).unwrap();
        if let Answer::In { credentials, .. } = &mut yes {
            credentials.extend(extra.clone());
        }
        let sealed = keys.seal_answer(&yes.encode(), name);
        Some(hers.data_as(&real, name.clone(), &encode_answer(&sealed)))
    });
    phone.joins.join(&made.text).await.unwrap();
    let certs = &phone.kept.certs;
    assert_eq!(
        certs.get_valid(&own.name).unwrap().public_key[..],
        own.raw()
    );
    let hers = alice.device("laptop");
    assert_eq!(phone.told(|t| t.grants[0].key), hers.digest());
    assert_eq!(
        certs.get_valid(&hers.name).unwrap().public_key[..],
        hers.raw()
    );
}

/// Who holds the code answers in Alice's place: `make` turns her answer into theirs, signed by
/// `by`.
fn pose(w: &World, made: &Code, by: &Key, make: impl Fn(Answer) -> Answer + Send + 'static) {
    let c = ShortCode::parse(&made.text, true).unwrap();
    let keys = CodeKeys::new(&c.secret, &c.device);
    let by = by.clone();
    w.hub.bend(move |name, wire| {
        let data = Data::decode(wire).unwrap();
        let sealed = decode_answer(data.content().unwrap()).unwrap();
        let hers = Answer::decode(keys.open_answer(&sealed, name).unwrap()).unwrap();
        let sealed = keys.seal_answer(&make(hers).encode(), name);
        Some(by.data(name.clone(), &encode_answer(&sealed)))
    });
}

/// A guest's or node's device proves whose it is, and still lets nobody in.
#[tokio::test]
async fn jj2_a_guest_device_lets_nobody_in() {
    let bob = Person::named("/bob", &["member/phone", "guest/tv"]).await;
    let said = async |d: &str| {
        let key = bob.device(d);
        let who = Opened::open(&showing(&bob, d), &bob.lineage()).await;
        let code = ShortCode {
            device: key.device(),
            contact: None,
            secret: [7; 16],
            fingerprint: who.as_ref().unwrap().fingerprint().to_vec(),
        };
        let policy = n("/bob/32=pol").append([1; 16]);
        let version = policy.append_component(ndn_packet::NameComponent::new(
            162,
            Bytes::from_static(&[5; 32]),
        ));
        let answer = key.data(ndn_pair_code::intro_prefix(&key.device()).append("x"), &[]);
        let answer = Data::decode(answer).unwrap();
        let checked = check(&code, None, who, Role::Write, version, answer).await;
        checked.map(|let_in| assert!(let_in.is_some()))
    };
    let e = assert_reason(said("tv").await, AskInviter, 163);
    assert!(e.why.contains("guest or node device"), "{}", e.why);
    said("phone").await.unwrap();
}

fn showing(p: &Person, d: &str) -> Vec<Bytes> {
    let mut of = p.shows(d);
    of.pop();
    of
}

#[tokio::test(start_paused = true)]
async fn jj2_only_the_person_of_the_code_is_taken_in() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let made = code(&laptop, &p).await;
    let phone = w.device("bob", "phone").await;
    let (alice, mallory) = (w.p("alice"), w.p("mallory"));
    let false_alice = Person::posing("/alice", &["admin/laptop"]).await;

    let shows = |of: Vec<Bytes>| {
        move |a: Answer| match a {
            Answer::In { role, version, .. } => Answer::In {
                role,
                version,
                credentials: of.clone(),
                lineage: Vec::new(),
            },
            no => no,
        }
    };
    let names = |v: Name| {
        move |a: Answer| match a {
            Answer::In {
                role,
                credentials,
                lineage,
                ..
            } => Answer::In {
                role,
                version: v.clone(),
                credentials,
                lineage,
            },
            no => no,
        }
    };
    let laptop_key = alice.device("laptop");
    let pol = laptop.heads(&p).await[0].name().clone();
    let c = pol.components();
    let of = |ns: &str, kw: &str| {
        let mut x = n(&format!("{ns}/32={kw}"));
        for c in &c[alice.ns.len() + 1..] {
            x = x.append_component(c.clone());
        }
        x
    };
    type Make = Box<dyn Fn(Answer) -> Answer + Send>;
    let cases: Vec<(&Key, Make)> = vec![
        // Another device of hers.
        (
            alice.device("tablet"),
            Box::new(shows(showing(alice, "tablet"))),
        ),
        // Another person, and another who took her name.
        (mallory.device("d"), Box::new(shows(showing(mallory, "d")))),
        (
            false_alice.device("laptop"),
            Box::new(shows(showing(&false_alice, "laptop"))),
        ),
        // Her context without the certificate, and none at all.
        (
            laptop_key,
            Box::new(shows(showing(alice, "laptop")[..1].to_vec())),
        ),
        (
            laptop_key,
            Box::new(shows(showing(alice, "laptop")[1..].to_vec())),
        ),
        // A version of somebody else's, and one that is no policy version.
        (laptop_key, Box::new(names(of("/bob", "pol")))),
        (laptop_key, Box::new(names(of("/alice", "obj")))),
        (laptop_key, Box::new(names(n("/alice/32=pol")))),
    ];
    for (i, (by, make)) in cases.into_iter().enumerate() {
        pose(&w, &made, by, make);
        let e = assert_reason(phone.joins.join(&made.text).await, AskInviter, 163);
        assert!(
            phone.kept.keyring.held(&n("/alice")).is_none(),
            "{i}: {}",
            e.why
        );
        assert!(phone.told(|t| t.adopted.is_empty()), "{i}");
        assert_eq!(records(&phone), 0, "{i}");
    }
    let released = phone.told(|t| t.released.len());
    assert_eq!(released, phone.told(|t| t.reached.len()));

    // Her credentials under another's signature: anybody on the way can do that.
    pose(&w, &made, mallory.device("d"), |a| a);
    let e = assert_reason(phone.joins.join(&made.text).await, RetryLater, 161);
    assert!(e.why.contains("couldn't be verified"), "{}", e.why);
    assert!(phone.told(|t| t.adopted.is_empty()));
    assert_eq!(records(&phone), 0);

    // A field of newer software ends it; a damaged answer, or one nobody can open, doesn't.
    let c = ShortCode::parse(&made.text, true).unwrap();
    let keys = CodeKeys::new(&c.secret, &c.device);
    let key = laptop_key.clone();
    w.hub.bend(move |name, _| {
        let sealed = keys.seal_answer(&[0xFD, 0x08, 0xF1, 0], name);
        Some(key.data(name.clone(), &encode_answer(&sealed)))
    });
    let r = phone.joins.join(&made.text).await;
    assert_reason(r, ndn_refusal::NextStep::Upgrade, 160);
    let seen = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&seen);
    w.hub.bend(move |name, wire| {
        let data = Data::decode(wire.clone()).unwrap();
        let mut content = data.content().unwrap().to_vec();
        match count.fetch_add(1, Ordering::SeqCst) {
            0 => *content.last_mut().unwrap() ^= 1,
            1 => content = encode_answer(&[0; 40]).to_vec(),
            2 => content.clear(),
            // Only the signature is damaged.
            3 => {
                let mut wire = wire.to_vec();
                *wire.last_mut().unwrap() ^= 1;
                return Some(wire.into());
            }
            _ => return Some(wire),
        }
        Some(ndn_packet::encode::DataBuilder::new(name.clone(), &content).sign_digest_sha256())
    });
    phone.joins.join(&made.text).await.unwrap();
    assert_eq!(seen.load(Ordering::SeqCst), 5);
    assert_eq!(records(&phone), 1);
}

/// Whatever octet of an answer is changed on the way, it counts as nothing, and so does the
/// answer to another ask.
#[tokio::test(start_paused = true)]
async fn jj2_an_answer_changed_on_the_way_is_none() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let made = code(&laptop, &p).await;
    let c = ShortCode::parse(&made.text, true).unwrap();
    let keys = CodeKeys::new(&c.secret, &c.device);
    let asked = super::invite::ask(w.p("bob"), "phone", &made);
    let name = (*asked.ask.name).clone();
    let wire = laptop.joins.inner.answer(&asked.ask).await.unwrap();
    // What becomes of it: `None` when it counts as nothing.
    let heard = async |wire: Vec<u8>, name: &Name| {
        let data = Data::decode(wire.into())
            .ok()
            .filter(|d| *d.name == *name)?;
        let (data, answer) = opens(&keys, name, data)?;
        let Ok(Answer::In {
            role,
            version,
            credentials,
            lineage,
        }) = answer
        else {
            panic!("{answer:?}")
        };
        let who = Opened::open(&credentials, &lineage).await;
        let checked = check(&c, None, who, role, version, data).await;
        checked.expect("nothing sealed is changed")
    };
    assert!(heard(wire.to_vec(), &name).await.is_some());
    let mut opened = 0;
    for at in 0..wire.len() {
        for bit in [1, 0x80] {
            let mut bent = wire.to_vec();
            bent[at] ^= bit;
            opened += usize::from(
                Data::decode(bent.clone().into())
                    .is_ok_and(|d| *d.name == name && opens(&keys, &name, d).is_some()),
            );
            assert!(heard(bent, &name).await.is_none(), "octet {at}");
        }
    }
    assert!(opened >= 64, "the signature's octets alone: {opened}");
    let other = super::invite::ask(w.p("bob"), "phone", &made);
    let data = Data::decode(wire.clone()).unwrap();
    assert!(opens(&keys, &other.ask.name, data).is_none());

    // Nothing true comes for the whole time; then it does, by the same code.
    let phone = w.device("bob", "phone").await;
    w.hub.bend(|_, wire| {
        let mut wire = wire.to_vec();
        *wire.last_mut().unwrap() ^= 1;
        Some(wire.into())
    });
    let e = assert_reason(phone.joins.join(&made.text).await, RetryLater, 161);
    assert!(e.why.contains("couldn't be verified"), "{}", e.why);
    assert!(phone.told(|t| t.adopted.is_empty()));
    w.hub.bend(|_, wire| Some(wire));
    phone.joins.join(&made.text).await.unwrap();
}

/// She says "later" to the first ask, and that comes again in the place of every second answer.
#[tokio::test(start_paused = true)]
async fn jj4_an_older_later_comes_again() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let made = code(&laptop, &p).await;
    let phone = w.device("bob", "phone").await;
    laptop.told(|t| t.refuses = Some(busy()));
    let (host, mut old, mut n) = (Arc::clone(&laptop.host), None, 0);
    w.hub.bend(move |_, wire| {
        host.told.lock().refuses = None;
        n += 1;
        let old = old.get_or_insert(wire.clone()).clone();
        Some(if n % 2 == 0 { old } else { wire })
    });
    phone.joins.join(&made.text).await.unwrap();
    assert_eq!(asks(&phone), 3);
}

#[tokio::test(start_paused = true)]
async fn jj2_a_refusal_and_an_inviter_who_can_t_be_taken_in() {
    let mut w = World::new().await;
    let (laptop, p) = w.alice().await;
    let phone = w.device("bob", "phone").await;
    let made = code(&laptop, &p).await;
    laptop.joins.close_code(&made.id).await.unwrap();
    let e = assert_reason(phone.joins.join(&made.text).await, AskInviter, 162);
    assert!(e.why.contains("withdrawn"), "{}", e.why);
    assert_eq!((records(&phone), phone.told(|t| t.released.len())), (0, 1));

    // Somebody under her name is known here.
    let erin = w.device("erin", "d").await;
    let notes = erin.plain("notes", &[]).await;
    let hers = code(&erin, &notes).await;
    let under = Person::named("/erin/fan", &["member/d"]).await;
    take_in(&phone.kept.keyring, &under.contexts).await;
    assert_reason(phone.joins.join(&hers.text).await, AskInviter, 164);
    let made = code(&laptop, &p).await;

    // The host's word goes through; its silence ends.
    let no = Refused {
        reason: Reason::new(AskOwner, 9),
        why: "a fork of her history is known".into(),
        retry_after_ms: None,
    };
    phone.told(|t| t.refuses = Some(no.clone()));
    assert_eq!(phone.joins.join(&made.text).await, Err(no));
    phone.told(|t| t.refuses = None);
    phone.told(|t| t.hangs = true);
    let began = Instant::now();
    assert_reason(phone.joins.join(&made.text).await, RetryLater, 163);
    assert!(began.elapsed() < Duration::from_secs(6));
    phone.told(|t| t.hangs = false);
    assert_eq!(records(&phone), 0);

    // Her laptop's key is revoked, which this device knows and the laptop doesn't say.
    w.publish("alice", |a| a.revoked.push(n("/alice/admin/laptop/KEY/1")));
    let carol = w.device("carol", "d").await;
    take_in(&carol.kept.keyring, &w.p("alice").contexts).await;
    let other = code(&laptop, &p).await;
    assert_reason(carol.joins.join(&other.text).await, AskInviter, 163);
    assert_eq!(records(&carol), 0);

    phone.joins.join(&made.text).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn jj3_nobody_answers() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let made = code(&laptop, &p).await;
    let phone = w.device("bob", "phone").await;
    w.hub.online(&laptop.name(), false);
    let began = Instant::now();
    let e = assert_reason(phone.joins.join(&made.text).await, RetryLater, 161);
    assert_eq!(began.elapsed(), Duration::from_secs(30));
    assert!(e.why.contains("a day ago"), "{}", e.why);
    assert!(asks(&phone) > 3);
    let names: std::collections::BTreeSet<Name> =
        (phone.hub.introductions(&phone.name()).into_iter())
            .map(|a| a.name)
            .collect();
    assert_eq!(names.len(), 1, "the same ask while nothing comes");
    assert_eq!(phone.told(|t| t.released.clone()), [laptop.name()]);

    // Given up midway.
    let r = tokio::time::timeout(Duration::from_secs(7), phone.joins.join(&made.text)).await;
    assert!(r.is_err());
    assert_eq!(phone.told(|t| (t.reached.len(), t.released.len())), (2, 2));
    // Two joins at once by one device's codes: the one that ends leaves the other its way.
    let other = code(&laptop, &laptop.plain("notes", &[]).await).await;
    let short = tokio::time::timeout(Duration::from_secs(7), phone.joins.join(&other.text));
    let long = async {
        secs(1).await;
        phone.joins.join(&made.text).await
    };
    let before = async {
        secs(8).await;
        phone.told(|t| t.released.len())
    };
    let (r, _, released) = tokio::join!(short, long, before);
    assert!(r.is_err());
    assert_eq!(released, 2);
    assert_eq!(phone.told(|t| t.released.len()), 3);
    let sent = asks(&phone);
    secs(60).await;
    assert_eq!(asks(&phone), sent);

    // A dial that never succeeds, and one that does the third time.
    phone.told(|t| t.unreachable = vec!["no route".into(); 100]);
    let began = Instant::now();
    assert_reason(phone.joins.join(&made.text).await, RetryLater, 161);
    assert_eq!(began.elapsed(), Duration::from_secs(30));
    assert_eq!(asks(&phone), sent);
    w.hub.online(&laptop.name(), true);
    phone.told(|t| t.unreachable.truncate(2));
    phone.joins.join(&made.text).await.unwrap();
    let last = phone.told(|t| t.reached.last().cloned()).unwrap();
    assert_eq!(
        last,
        (laptop.name(), Some("192.0.2.7:4433".parse().unwrap()))
    );
}

#[tokio::test(start_paused = true)]
async fn jj4_later_then_in() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let made = code(&laptop, &p).await;
    let phone = w.device("bob", "phone").await;
    laptop.told(|t| t.refuses = Some(busy()));
    let heals = async {
        until(
            "three were told later",
            Duration::from_secs(20),
            async || asks(&phone) >= 3,
        )
        .await;
        laptop.told(|t| t.refuses = None);
    };
    let (r, ()) = tokio::join!(phone.joins.join(&made.text), heals);
    r.unwrap();
    let sent = phone.hub.introductions(&phone.name());
    let at: Vec<u64> = sent
        .windows(2)
        .map(|w| (w[1].at - w[0].at).as_secs())
        .collect();
    assert_eq!(at, [1, 2, 4], "the pauses");
    let mut names: Vec<Name> = sent.into_iter().map(|a| a.name).collect();
    names.dedup();
    assert_eq!(names.len(), 4);

    // Later to the end: her word, and the code still works.
    let carol = w.device("carol", "d").await;
    let made = code(&laptop, &p).await;
    laptop.told(|t| t.refuses = Some(busy()));
    let began = Instant::now();
    let e = assert_reason(carol.joins.join(&made.text).await, RetryLater, 162);
    assert_eq!(began.elapsed(), Duration::from_secs(30));
    assert!(!e.why.contains("busy"), "her own trouble stays with her");
    laptop.told(|t| t.refuses = None);
    carol.joins.join(&made.text).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn jj5_killed_once_it_was_let_in() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let made = code(&laptop, &p).await;
    let phone = w.device("bob", "phone").await;
    w.hub.lose(&n("/alice/32=pol"));
    w.hub.lose(&n("/alice/32=acl"));
    let r = tokio::time::timeout(Duration::from_secs(10), phone.joins.join(&made.text)).await;
    assert!(r.is_err());
    assert_eq!(records(&phone), 1);
    let phone = phone.restart().await;
    let sent = asks(&phone);
    let [entry] = &phone.joins.joined()[..] else {
        panic!("one");
    };
    assert_eq!(entry.joined.collection, p);
    assert_reason::<()>(Err(entry.waiting.clone().unwrap()), RetryLater, 163);
    w.hub.find_all();
    w.hub.online(&laptop.name(), true);
    let j = phone.joins.join(&made.text).await.unwrap();
    assert_eq!(j.collection, p);
    assert_eq!(asks(&phone), sent, "nobody is asked again");
    assert!(
        phone.told(|t| t.grants.len()) >= 2,
        "the link too is told again"
    );
    phone.write(&p, "hello").await.unwrap();
    assert_eq!(phone.joins.joined()[0].waiting, None);
}

/// Join while `held_back` is, until the wait ends: what it says; then with everything there.
async fn while_missing(w: &World, who: (&str, &str), made: &Code, names: &str) -> Dev {
    let dev = w.device(who.0, who.1).await;
    let began = Instant::now();
    let e = assert_reason(dev.joins.join(&made.text).await, RetryLater, 163);
    let took = began.elapsed();
    assert!(
        took >= Duration::from_secs(60) && took < Duration::from_secs(64),
        "{took:?}"
    );
    assert!(e.why.contains(names), "{} doesn't name {names}", e.why);
    let waiting = dev.joins.joined()[0].waiting.clone().unwrap();
    assert_eq!(waiting.reason, e.reason);
    w.hub.find_all();
    dev.joins.join(&made.text).await.unwrap();
    assert_eq!(dev.joins.joined()[0].waiting, None);
    dev
}

#[tokio::test(start_paused = true)]
async fn jj6_it_returns_only_when_one_can_write() {
    // What is lost: the policy version; the key packet; nothing, and the context of a reader he
    // never met hides: that holds up neither the join nor what he writes.
    for (what, says) in [
        ("/alice/32=pol", Some("the policy version")),
        ("/alice/32=key", Some("key packet")),
        ("/carol", None),
    ] {
        let w = World::new().await;
        let laptop = w.device("alice", "laptop").await;
        take_in(&laptop.kept.keyring, &w.p("carol").contexts).await;
        let cert = w.p("carol").enc[0].2.clone();
        laptop.objects.store().insert(cert).unwrap();
        let p = laptop.sealed("photos", &[n("/carol")]).await;
        let made = code(&laptop, &p).await;
        let phone = match says {
            Some(says) => {
                w.hub.lose(&n(what));
                while_missing(&w, ("bob", "phone"), &made, says).await
            }
            None => {
                w.hub.hide(&n(what));
                let phone = w.device("bob", "phone").await;
                phone.joins.join(&made.text).await.unwrap();
                phone
            }
        };
        phone.write(&p, "hello").await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn jj6_it_returns_only_when_one_can_read() {
    for what in ["/alice/32=acl", "/alice/32=key"] {
        let w = World::new().await;
        let (laptop, p) = w.alice().await;
        let made = laptop.joins.invite(&p, read()).await.unwrap();
        w.hub.lose(&n(what));
        let says = match what {
            "/alice/32=key" => "key packet".to_string(),
            _ => n(what).to_string(),
        };
        let phone = while_missing(&w, ("bob", "phone"), &made, &says).await;
        assert!(phone.readers(&p).await.contains(&n("/bob")), "{what}");
        // What it lacked was asked for by name.
        let named = |x: &Name| *x != made_version(&phone);
        assert!(phone.told(|t| t.followed.iter().any(|(_, w)| w.iter().any(named))));
    }
}

fn made_version(dev: &Dev) -> Name {
    let all = dev.joins.inner.joined.lock();
    all.values().next().unwrap().rec.version.clone()
}

/// He joined by one device of hers, then by a code of another: the first has no part in it any
/// more.
#[tokio::test(start_paused = true)]
async fn jj5_joined_again_by_another_device() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let phone = w.device("bob", "phone").await;
    let made = code(&laptop, &p).await;
    phone.joins.join(&made.text).await.unwrap();
    let tablet = w.device("alice", "tablet").await;
    tablet.take(&laptop, &p).await;
    tablet.notices.join(&p).await.unwrap();
    let made = code(&tablet, &p).await;
    phone.joins.join(&made.text).await.unwrap();
    let keys = [&laptop, &tablet].map(|d| d.kept.key.digest());
    assert_eq!(phone.told(|t| t.revoked.clone()), [(keys[0], p.prefix())]);
    assert_eq!(phone.told(|t| t.grants.last().unwrap().key), keys[1]);
}

#[tokio::test(start_paused = true)]
async fn jj6_not_while_two_lists_stand_or_a_head_removes_him() {
    for removes in [false, true] {
        let w = World::new().await;
        let (laptop, p) = w.alice().await;
        let tablet = w.device("alice", "tablet").await;
        tablet.take(&laptop, &p).await;
        // Apart from the laptop, which lets Bob in.
        for person in ["carol", "bob"] {
            take_in(&tablet.kept.keyring, &w.p(person).contexts).await;
            let cert = w.p(person).enc[0].2.clone();
            tablet.objects.store().insert(cert).unwrap();
        }
        if removes {
            tablet.let_go(&p, &n("/bob")).await;
        } else {
            let one = vec![reader(&n("/carol"))];
            tablet.access.change_list(&p, one).await.unwrap();
        }
        let made = code(&laptop, &p).await;
        let phone = w.device("bob", "phone").await;
        w.hub.lose(&n("/alice/32=pol"));
        let told = async {
            until("he is let in", Duration::from_secs(20), async || {
                records(&phone) == 1
            })
            .await;
            // Both heads are his to see, and nobody merges them.
            phone.take_raw(&tablet, &p.owner).await;
            w.hub.find_all();
        };
        let (r, ()) = tokio::join!(phone.joins.join(&made.text), told);
        let e = assert_reason(r, RetryLater, 163);
        let says = if removes { "let go" } else { "disagree" };
        assert!(e.why.contains(says), "{}", e.why);
        assert_eq!(phone.heads(&p).await.len(), 2);

        // A minute of waiting leaves nothing written behind.
        let written = |i: usize| phone.kept.disks[i].under(&n("/localhost/ndn-object")).len();
        let before = [written(0), written(3)];
        assert_reason(phone.joins.join(&made.text).await, RetryLater, 163);
        assert_eq!([written(0), written(3)], before);
        if !removes {
            laptop.take(&tablet, &p).await;
            let who = Admission {
                person: n("/bob"),
                write: true,
                readmit: Vec::new(),
            };
            laptop.access.admit(&p, &who).await.unwrap();
            phone.joins.join(&made.text).await.unwrap();
            phone.write(&p, "hello").await.unwrap();
        }
    }
}

#[tokio::test(start_paused = true)]
async fn jj7_another_device_of_his_with_the_same_code() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let made = code(&laptop, &p).await;
    let phone = w.device("bob", "phone").await;
    phone.joins.join(&made.text).await.unwrap();
    let other = w.device("bob", "laptop").await;
    let e = assert_reason(other.joins.join(&made.text).await, AskInviter, 160);
    assert!(e.why.contains("ask for a new one"), "{}", e.why);
    assert_eq!(records(&other), 0);
}

#[tokio::test(start_paused = true)]
async fn jj8_let_go_and_in_again_by_a_new_code() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let first = code(&laptop, &p).await;
    let phone = w.device("bob", "phone").await;
    phone.joins.join(&first.text).await.unwrap();
    laptop.let_go(&p, &n("/bob")).await;
    until("he knows", Duration::from_secs(30), async || {
        phone.policy.removed(&p).await.unwrap().contains(&n("/bob"))
    })
    .await;
    // The old code asks again, and is refused; its record is gone.
    let sent = asks(&phone);
    assert_reason(phone.joins.join(&first.text).await, AskInviter, 165);
    assert!(asks(&phone) > sent);
    assert_eq!(records(&phone), 0);

    // Alice makes a code that brings him back.
    let back = Offer {
        readmit: Some(n("/bob")),
        ..Offer::default()
    };
    let second = laptop.joins.invite(&p, back).await.unwrap();
    phone.joins.join(&second.text).await.unwrap();
    phone.write(&p, "back").await.unwrap();
    assert_eq!(records(&phone), 1);
}

/// jj10: who leaves is in no more, and the inviter's device may not link back; a new code lets
/// them in again.
#[tokio::test(start_paused = true)]
async fn jj10_who_left_comes_back_by_a_new_code() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let first = code(&laptop, &p).await;
    let phone = w.device("bob", "phone").await;
    phone.joins.leave(&p).await.unwrap();
    phone.joins.join(&first.text).await.unwrap();
    let before = phone.told(|t| t.revoked.len());
    phone.joins.leave(&p).await.unwrap();
    assert_eq!(records(&phone), 0);
    assert!(phone.joins.joined().is_empty());
    assert_eq!(phone.joins.joined_by(&first.text).unwrap(), None);
    assert_eq!(phone.told(|t| t.revoked.len()), before + 1);
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!(phone.told(|t| t.revoked.len()), before + 1);

    let second = code(&laptop, &p).await;
    phone.joins.join(&second.text).await.unwrap();
    phone.write(&p, "back").await.unwrap();
    assert_eq!(records(&phone), 1);
}

/// jj11: by a join that rests no link goes; its record stays, and the links are there again
/// without a code once it rests no more.
#[tokio::test(start_paused = true)]
async fn jj11_no_link_goes_by_a_join_that_rests() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let made = code(&laptop, &p).await;
    let phone = w.device("bob", "phone").await;
    phone.joins.join(&made.text).await.unwrap();
    tokio::time::sleep(Duration::from_secs(60)).await;
    let told = || phone.told(|t| (t.grants.len(), t.revoked.len()));
    let of = || phone.joins.surface().collections().len();
    let (grants, revoked) = told();
    assert_eq!(of(), 1);
    let shares = || phone.joins.surface().shared_with(&p.owner).len();
    assert_eq!(shares(), 1);
    // Also while the index still names it.
    phone.joins.index_says([p.clone()].into());
    for _ in 0..2 {
        phone.joins.rests([p.clone()].into()).await;
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(told(), (grants, revoked + 1));
        assert_eq!((of(), records(&phone), shares()), (0, 1, 0));
    }
    phone.joins.rests([].into()).await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(told(), (grants + 1, revoked + 1));
    assert_eq!(of(), 1);
}

/// By the index alone there are paths to a collection, and its owner's devices get no link.
#[tokio::test(start_paused = true)]
async fn wy_the_index_alone_lets_nobody_in() {
    let w = World::new().await;
    let (_laptop, p) = w.alice().await;
    let phone = w.device("bob", "phone").await;
    phone.joins.index_says([p.clone()].into());
    tokio::time::sleep(Duration::from_secs(60)).await;
    let s = phone.joins.surface();
    let joined = s.routes().joined;
    assert_eq!(joined.len(), 1);
    assert!(joined[0].owned.contains(&p.owner));
    assert!(s.shared_with(&p.owner).is_empty());
}

/// ji11 from the other side: this device joins, and somebody under the inviter's name asks it
/// at the same moment.
#[tokio::test(start_paused = true)]
async fn jj_one_adoption_at_a_time_both_ways() {
    let mut seen = [0; 2];
    for k in 0..10 {
        let w = World::new().await;
        let erin = w.device("erin", "d").await;
        let p = erin.plain("notes", &[]).await;
        let made = code(&erin, &p).await;
        let phone = w.device("bob", "phone").await;
        phone.told(|t| t.yields = true);
        let own = phone.plain("mine", &[]).await;
        let mine = code(&phone, &own).await;
        let under = Person::named("/erin/fan", &["member/d"]).await;
        let asks = super::invite::ask(&under, "d", &mine);
        // The join is far on its way when the ask comes.
        let late = async {
            tokio::time::sleep(Duration::from_millis(52 + k)).await;
            asks.to(&phone).await
        };
        let (joined, asked, _) = beside(0, phone.joins.join(&made.text), late).await;
        let held = |ns: &str| phone.kept.keyring.held(&n(ns)).is_some();
        assert!(held("/erin") != held("/erin/fan"), "{k}: both, or neither");
        match joined {
            Ok(_) => {
                assert_eq!(asked, Some(Answer::No(crate::refusal::CONFLICT)));
                seen[0] += 1;
            }
            r => {
                assert_reason(r, AskInviter, 164);
                seen[1] += 1;
            }
        }
    }
    assert!(seen[0] > 0 && seen[1] > 0, "{seen:?}");
}

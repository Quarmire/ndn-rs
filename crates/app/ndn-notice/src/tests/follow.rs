//! nf1–nf10 (SHAPES-DATA-CORE §13.5): hearing other devices, fetching what they name, and what
//! an answer must pass.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_object::VersionName;
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::{Data, Interest, Name, NameComponent};
use ndn_policy::{PolicyBody, PolicyId, Removal};
use ndn_refusal::NextStep;
use ndn_security::{CertCache, Certificate};
use sha2::{Digest, Sha256};
use tokio::time::{Instant, sleep};

use super::assert_reason;
use super::world::*;
use crate::wire::{Notice, gid_of};
use crate::{Changed, NoticeAlert, Notices};

const LONG: Duration = Duration::from_secs(120);
const FAR: u64 = u64::MAX / 1_000_000;

/// `/o`'s laptop with a collection of `writers`, and what the others need to hear.
async fn group(w: &World, writers: &[&Key]) -> (Dev, PolicyId, VersionName) {
    let o = w.device(&w.pp.laptop).await;
    let (p, pv) = o.create("photos", writers).await;
    o.notices.announced(&p).await.unwrap();
    (o, p, pv)
}

async fn follows(d: &Dev, p: &PolicyId, pv: &VersionName) {
    d.notices.join(p).await.unwrap();
    until("the policy", LONG, async || d.has(pv.name())).await;
}

fn held(d: &Dev, of: &Name, p: &PolicyId) -> u64 {
    d.log(of, p).last().map_or(0, |x| x.seq)
}

fn digest(w: &Bytes) -> [u8; 32] {
    Sha256::digest(w).into()
}

/// A packet at `name` that `by` signed naming `locator` as its key.
fn forged(by: &Key, locator: &Name, name: &Name, content: &[u8]) -> Bytes {
    let as_other = Key {
        name: locator.clone(),
        seed: by.seed,
    };
    as_other.data(name.clone(), content)
}

#[tokio::test(start_paused = true)]
async fn nf1_a_false_number_hides_no_genuine_next_one() {
    let w = World::new().await;
    let (o, p, pv) = group(&w, &[&w.pp.bob]).await;
    let (b, c) = (w.device(&w.pp.bob).await, w.device(&w.pp.carol).await);
    follows(&b, &p, &pv).await;
    follows(&c, &p, &pv).await;
    let me = b.device();
    let shouting = {
        let (hub, p, me) = (Arc::clone(&w.hub), p.clone(), me.clone());
        tokio::spawn(async move {
            loop {
                hub.shout(&p, &[(me.clone(), 1 << 60)]);
                sleep(Duration::from_millis(500)).await;
            }
        })
    };
    b.put(&pv, "a", b"1").await;
    until("the first", LONG, async || held(&c, &me, &p) == 1).await;
    for i in 2..6u64 {
        sleep(Duration::from_millis(3_700)).await;
        let forgery = i % 2 == 1;
        let at = Notice::name_of(&me, &gid_of(&p), i);
        if forgery {
            // One under a wrong signature, and one naming a key nobody has.
            let locator = if i == 3 {
                b.key.name.clone()
            } else {
                me.clone().append("KEY").append("none")
            };
            let content = Notice {
                device: me.clone(),
                gid: gid_of(&p),
                seq: i,
                prev: Some([1; 32]),
                names: absent(&b.key, 0..1),
            }
            .content();
            w.hub
                .cache(&at, forged(&w.pp.mallory, &locator, &at, &content));
        }
        b.put(&pv, "a", &i.to_be_bytes()).await;
        b.notices.announced(&p).await.unwrap();
        let most = if forgery { 24 } else { 20 };
        let most = Duration::from_secs(most);
        until("the next", most, async || held(&c, &me, &p) == i).await;
    }
    assert!(!c.has(absent(&b.key, 0..1)[0].get_prefix(5).name()));
    // Bob writes and goes; the owner's laptop, which announced here, has it.
    w.hub.online(&c.device(), false);
    b.put(&pv, "a", b"last").await;
    until("the laptop has it", LONG, async || held(&o, &me, &p) == 6).await;
    w.hub.online(&me, false);
    w.hub.online(&c.device(), true);
    let most = Duration::from_secs(24);
    until("from the laptop", most, async || held(&c, &me, &p) == 6).await;
    shouting.abort();
}

trait Prefix {
    fn get_prefix(&self, n: usize) -> VersionName;
}

impl Prefix for Name {
    /// The version whose Name is the first `n` components.
    fn get_prefix(&self, n: usize) -> VersionName {
        let c = self.components()[..n].iter().cloned();
        VersionName::parse(Name::from_components(c)).unwrap()
    }
}

/// A relay that keeps a forgery at the notices' names, which every forwarder behind it drops, is
/// a name that brings nothing: the device itself is asked for its copy.
#[tokio::test(start_paused = true)]
async fn nf1_a_name_that_brings_nothing_is_asked_of_the_device() {
    let w = World::new().await;
    let (_o, p, pv) = group(&w, &[&w.pp.bob]).await;
    let (b, c) = (w.device(&w.pp.bob).await, w.device(&w.pp.carol).await);
    follows(&b, &p, &pv).await;
    follows(&c, &p, &pv).await;
    let me = b.device();
    w.hub.lose(&me.clone().append_component(ntc()));
    for i in 1..4u64 {
        b.put(&pv, "a", &[i as u8]).await;
        let most = Duration::from_secs(20);
        until("Bob's next", most, async || held(&c, &me, &p) == i).await;
    }
}

#[tokio::test(start_paused = true)]
async fn nf2_a_device_that_may_not_announce_moves_nothing() {
    let w = World::new().await;
    let (o, p, pv) = group(&w, &[&w.pp.bob, &w.pp.mallory]).await;
    let c = w.device(&w.pp.carol).await;
    follows(&c, &p, &pv).await;
    // Mallory is removed, Bob's laptop is revoked.
    let mut b = body(&[&w.pp.bob]);
    b.removes = vec![Removal {
        person: w.pp.mallory.person(),
        rid: [1; 16],
        cuts: Vec::new(),
    }];
    let r = o.change(&p, b).await;
    until("the removal", LONG, async || c.has(r.name())).await;
    c.adopt(w.pp.revoking("bob", 2, &w.pp.bob2, &[]));
    let stranger = Key::new("/dave/member/d/KEY/1", 61);
    secs(30).await;
    w.hub.clear();
    for (key, asked) in [
        (&stranger, false),
        (&w.pp.mallory, false),
        (&w.pp.guest, true),
        (&w.pp.bob2, true),
    ] {
        let mut h = Hand::new(&w.hub, key, &p);
        h.say(absent(key, 0..3));
        secs(60).await;
        h.tell();
        secs(60).await;
        assert!(c.log(&key.device(), &p).is_empty(), "{}", key.name);
        let by_name = c.asked_for(&key.device().append_component(ntc()));
        assert_eq!(by_name > 0, asked, "{}", key.name);
        assert_eq!(c.asked_for(&key.person().append_component(obj())), 0);
        assert_eq!(c.asked_for(&key.name), 0, "no certificate of {}", key.name);
    }
    assert!(!c.notices.devices(&p).contains(&w.pp.bob2.device()));
    assert!(c.host.wants.lock().is_empty(), "no context of a stranger");
}

/// A writer heard before the policy that names them is here is looked at once it is, with no
/// further word from anybody.
#[tokio::test(start_paused = true)]
async fn nf2_a_writer_heard_too_early_is_looked_at_once_known() {
    let w = World::new().await;
    let (o, p, pv) = group(&w, &[&w.pp.bob]).await;
    let policy = o.objects.store().fetch(pv.name()).unwrap().unwrap();
    w.hub.online(&o.device(), false);
    let c = w.device(&w.pp.carol).await;
    c.notices.join(&p).await.unwrap();
    let mut bob = Hand::new(&w.hub, &w.pp.bob, &p);
    let mut stranger = Hand::new(&w.hub, &w.pp.mallory, &p);
    stranger.say(absent(&w.pp.mallory, 0..1));
    bob.say(absent(&w.pp.bob, 0..1));
    secs(20).await;
    assert_eq!(c.asked_for(&w.pp.bob.device()), 0, "nobody known yet");
    c.policy.admit(policy).await.unwrap();
    let me = w.pp.bob.device();
    let most = Duration::from_secs(1);
    until("his notice", most, async || held(&c, &me, &p) == 1).await;
    assert_eq!(c.asked_for(&w.pp.mallory.device()), 0);
}

/// A writer whose trust context was missing is looked at as soon as it is here, however long
/// the pause after the looks in vain.
#[tokio::test(start_paused = true)]
async fn nf2_a_writer_is_looked_at_once_their_context_is_here() {
    let w = World::new().await;
    let (_o, p, pv) = group(&w, &[&w.pp.bob]).await;
    let o = Opts {
        strangers: vec!["bob"],
        ..Opts::default()
    };
    let c = w.device_with(&w.pp.carol, o).await;
    follows(&c, &p, &pv).await;
    let mut bob = Hand::new(&w.hub, &w.pp.bob, &p);
    let me = w.pp.bob.device();
    bob.say(absent(&w.pp.bob, 0..1));
    secs(60).await;
    assert_eq!(held(&c, &me, &p), 0);
    // A look has just ended, so the next is 16 s away.
    w.hub.clear();
    let looks = || c.asked_for(&me.clone().append_component(ntc())) > 0;
    until("a look", LONG, async || looks()).await;
    secs(5).await;
    w.hub.clear();
    c.keyring.adopt(Arc::new(w.pp.context("bob", 1))).unwrap();
    let most = Duration::from_secs(1);
    until("his notice", most, async || held(&c, &me, &p) == 1).await;
}

/// Also when it comes while a look still waits for somebody who says nothing.
#[tokio::test(start_paused = true)]
async fn nf2_a_context_that_comes_ends_the_look_under_way() {
    let w = World::new().await;
    let (_o, p, pv) = group(&w, &[&w.pp.bob]).await;
    let lacks = Opts {
        strangers: vec!["bob"],
        ..Opts::default()
    };
    let c = w.device_with(&w.pp.carol, lacks).await;
    follows(&c, &p, &pv).await;
    let me = w.pp.bob.device();
    let mut bob = Hand::new(&w.hub, &w.pp.bob, &p);
    bob.say(absent(&w.pp.bob, 0..1));
    until("the host is asked", LONG, async || {
        !c.host.wants.lock().is_empty()
    })
    .await;
    sleep(Duration::from_millis(100)).await;
    c.keyring.adopt(Arc::new(w.pp.context("bob", 1))).unwrap();
    let most = Duration::from_millis(500);
    until("his notice", most, async || held(&c, &me, &p) == 1).await;
}

/// Of two persons one of whom is named under the other, a device is the nearer one's.
#[tokio::test(start_paused = true)]
async fn nf2_a_device_is_of_the_nearest_person_above_it() {
    let w = World::new().await;
    let (o, p, pv) = group(&w, &[&w.pp.carol, &w.pp.under_carol]).await;
    let far = w.device(&w.pp.under_carol).await;
    follows(&far, &p, &pv).await;
    let v = far.put(&pv, "mine", b"x").await;
    until("her version", LONG, async || o.has(v.name())).await;
    assert!(o.valid(&v).await);
    assert!(o.notices.devices(&p).contains(&far.device()));
    let near = w.device(&w.pp.carol).await;
    follows(&near, &p, &pv).await;
    let v = near.put(&pv, "mine", b"y").await;
    until("the other's", LONG, async || o.has(v.name())).await;
}

/// What a device was told of by another is asked of that one at once, though nobody was heard
/// in the group yet and the names themselves lead nowhere.
#[tokio::test(start_paused = true)]
async fn nf12_what_a_device_told_of_is_asked_of_it() {
    let w = World::new().await;
    let (o, p, pv) = group(&w, &[&w.pp.bob]).await;
    let pol = NameComponent::keyword(Bytes::from_static(b"pol"));
    w.hub.lose(&n("/o").append_component(pol));
    // Its notices are not to be had: nothing else says that it is there.
    w.hub.lose(&o.device().append_component(ntc()));
    let c = w.device(&w.pp.carol).await;
    c.notices.join(&p).await.unwrap();
    w.hub.clear();
    c.notices.want_from(&p, &[pv.name().clone()], &o.device());
    let most = Duration::from_millis(500);
    until("the version", most, async || c.has(pv.name())).await;
    until("in force", most, async || {
        !c.policy.policy_heads(&p).await.unwrap().is_empty()
    })
    .await;
    let asked = c.asked();
    let first = &asked[0];
    assert_eq!((&first.of, &first.name), (&Some(o.device()), pv.name()));
    // A context likewise, also when it was wanted before anybody told of it.
    let context = [
        NameComponent::keyword("trust-context".into()),
        NameComponent::new(ndn_packet::tlv_type::VERSION, vec![9].into()),
    ];
    let context = context.into_iter().fold(n("/dave"), Name::append_component);
    c.notices.want(&p, std::slice::from_ref(&context));
    secs(1).await;
    c.notices
        .want_from(&p, std::slice::from_ref(&context), &o.device());
    until("the host is asked", most, async || {
        let wants = c.host.wants.lock();
        (wants.iter()).any(|(x, of)| *x == context && of.first() == Some(&o.device()))
    })
    .await;
}

/// What the host wants is owed until it is here, also when it is here before the host wants it.
#[tokio::test(start_paused = true)]
async fn nf12_what_the_host_wants_is_owed_only_until_it_is_here() {
    let w = World::new().await;
    let (o, p, pv) = group(&w, &[&w.pp.bob]).await;
    let c = w.device(&w.pp.carol).await;
    c.notices.join(&p).await.unwrap();
    for _ in 0..2 {
        c.notices.want_from(&p, &[pv.name().clone()], &o.device());
        until("the version", LONG, async || c.has(pv.name())).await;
        secs(30).await;
        assert_eq!(c.notices.status(&p).owed, 0);
        assert!(c.notices.inner.st.lock().groups[&p].asked.is_empty());
    }
}

/// A writer's own device gives their trust context, which nobody else may have yet; a reader
/// gives none.
#[tokio::test(start_paused = true)]
async fn nf13_a_writer_s_device_gives_its_own_context() {
    let w = World::new().await;
    let (_o, p, pv) = group(&w, &[&w.pp.bob]).await;
    let (b, c) = (w.device(&w.pp.bob).await, w.device(&w.pp.carol).await);
    follows(&b, &p, &pv).await;
    follows(&c, &p, &pv).await;
    let gives = |d: &Dev| {
        let person = d.key.person();
        let word = NameComponent::keyword(Bytes::from_static(b"trust-context"));
        let of = person.clone().append_component(word);
        let i = InterestBuilder::new(copy_ask(&d.device(), &of)).build();
        let got = d.notices.answer(&Interest::decode(i).unwrap())?;
        assert_eq!(
            Data::decode(got).unwrap().content(),
            Some(&context_packet(&person))
        );
        Some(())
    };
    assert_eq!(gives(&b), None, "Bob told nothing here yet");
    b.put(&pv, "mine", b"m").await;
    b.notices.announced(&p).await.unwrap();
    assert_eq!(gives(&b), Some(()));
    assert_eq!(gives(&c), None, "a reader");
}

/// Whoever gave a notice is asked first for what it takes to check it, and for what it names:
/// the writer's own device may be out of reach.
#[tokio::test(start_paused = true)]
async fn nf13_who_gave_a_notice_is_asked_first() {
    let w = World::new().await;
    let (o, p, pv) = group(&w, &[&w.pp.bob]).await;
    let lacks = Opts {
        without: vec![w.pp.bob.name.clone()],
        strangers: vec!["bob"],
        ..Opts::default()
    };
    let c = w.device_with(&w.pp.carol, lacks).await;
    follows(&c, &p, &pv).await;
    until("she knows the laptop", LONG, async || {
        c.notices.devices(&p).contains(&o.device())
    })
    .await;
    w.hub.lose(&n("/bob"));
    let mut bob = Hand::new(&w.hub, &w.pp.bob, &p);
    let names = absent(&w.pp.bob, 0..1);
    let wire = bob.write(names.clone());
    let at = Notice::name_of(&w.pp.bob.device(), &gid_of(&p), 1);
    w.hub.lie(&o.device(), &at, wire);
    w.hub
        .lie(&o.device(), &w.pp.bob.name, w.certs[2].data_wire().unwrap());
    w.hub.clear();
    bob.tell();
    until("the host is asked", LONG, async || {
        !c.host.wants.lock().is_empty()
    })
    .await;
    let (of, sources) = c.host.wants.lock()[0].clone();
    assert!(of.has_prefix(&n("/bob")) && of.len() == 2, "{of}");
    assert_eq!(sources, [o.device(), w.pp.bob.device()]);
    c.keyring.adopt(Arc::new(w.pp.context("bob", 1))).unwrap();
    until("what it names", LONG, async || c.asked_for(&names[0]) > 0).await;
    let asked = c.asked();
    for name in [&w.pp.bob.name, &names[0]] {
        let first = asked.iter().find(|a| a.name.has_prefix(name)).unwrap();
        assert_eq!(first.of, Some(o.device()), "{name}");
    }
}

/// Everybody hears of a new notice at once, so whoever is asked for a copy may have it a moment
/// later only, and what it names later still: it is asked again soon.
#[tokio::test(start_paused = true)]
async fn nf14_a_copy_is_asked_again_soon() {
    let w = World::new().await;
    let (o, p, pv) = group(&w, &[&w.pp.bob]).await;
    let c = w.device(&w.pp.carol).await;
    follows(&c, &p, &pv).await;
    until("she knows the laptop", LONG, async || {
        c.notices.devices(&p).contains(&o.device())
    })
    .await;
    w.hub.lose(&n("/bob"));
    let mut bob = Hand::new(&w.hub, &w.pp.bob, &p);
    let at = absent(&w.pp.bob, 0..1)[0].get_prefix(5);
    let v = w.pp.bob.data(at.name().clone(), b"");
    let full = publish(&w.hub, &v);
    let wire = bob.write(vec![full.clone()]);
    let me = w.pp.bob.device();
    let at = Notice::name_of(&me, &gid_of(&p), 1);
    w.hub.clear();
    bob.tell();
    sleep(Duration::from_millis(150)).await;
    w.hub.lie(&o.device(), &at, wire);
    let most = Duration::from_millis(500);
    until("the notice", most, async || held(&c, &me, &p) == 1).await;
    let answered = || (c.asked().iter()).any(|a| a.answered && a.name == full);
    sleep(Duration::from_millis(150)).await;
    w.hub.lie(&o.device(), &full, v);
    until("what it names", most, async || answered()).await;
    // Of a number nobody has a notice for, no more than a few asks.
    secs(60).await;
    w.hub.clear();
    w.hub.shout(&p, &[(me.clone(), 2)]);
    secs(16).await;
    let more = c.asked_for(&me);
    assert!((5..=9).contains(&more), "{more} asks in 16 s");
}

/// A version nobody has is asked for a few times in its first round only: later it is no news,
/// and whoever passed its notice on has done nothing to be asked more.
#[tokio::test(start_paused = true)]
async fn nf14_an_absent_version_is_asked_once_a_round() {
    let w = World::new().await;
    let (o, p, pv) = group(&w, &[&w.pp.bob]).await;
    let c = w.device(&w.pp.carol).await;
    follows(&c, &p, &pv).await;
    until("she knows the laptop", LONG, async || {
        c.notices.devices(&p).contains(&o.device())
    })
    .await;
    w.hub.lose(&n("/bob"));
    let mut bob = Hand::new(&w.hub, &w.pp.bob, &p);
    let gone = absent(&w.pp.bob, 0..1);
    let wire = bob.write(gone.clone());
    let at = Notice::name_of(&w.pp.bob.device(), &gid_of(&p), 1);
    w.hub.lie(&o.device(), &at, wire);
    w.hub.clear();
    bob.tell();
    secs(90).await;
    let asked = c.asked();
    let of = |from: Option<Name>| {
        let of_it = asked.iter().filter(|a| a.name == gone[0] && a.of == from);
        of_it.count()
    };
    let (rounds, giver) = (of(None), of(Some(o.device())));
    assert!(rounds >= 3, "{rounds}");
    // The round under way may have asked the giver already, and the name not yet.
    assert!(
        (4..=rounds + 4).contains(&giver),
        "{giver} in {rounds} rounds"
    );
}

/// `/o`'s laptop, and its phone or Carol, whom `c`, Mallory's, hears as announcing members.
async fn two_members(w: &World) -> ([Dev; 2], PolicyId, Dev) {
    let (o, p, pv) = group(w, &[&w.pp.bob, &w.pp.carol]).await;
    let other = w.device(&w.pp.carol).await;
    follows(&other, &p, &pv).await;
    other.put(&pv, "hers", b"1").await;
    let lacks = Opts {
        strangers: vec!["bob"],
        ..Opts::default()
    };
    let c = w.device_with(&w.pp.mallory, lacks).await;
    follows(&c, &p, &pv).await;
    until("both are heard", LONG, async || {
        let of = c.notices.devices(&p);
        of.contains(&o.device()) && of.contains(&other.device())
    })
    .await;
    secs(10).await;
    w.hub.lose(&n("/bob"));
    ([o, other], p, c)
}

/// Only one member has the notice of a new device, and any may be asked first: the others are
/// asked in the same look. Once what it lacked is here, who gave it is asked again.
#[tokio::test(start_paused = true)]
async fn nf15_a_look_asks_one_member_after_the_other() {
    for turn in 0..10 {
        let w = World::new().await;
        let (members, p, c) = two_members(&w).await;
        let has = members[turn % 2].device();
        let mut bob = Hand::new(&w.hub, &w.pp.bob, &p);
        let wire = bob.write(absent(&w.pp.bob, 0..1));
        let me = w.pp.bob.device();
        let at = Notice::name_of(&me, &gid_of(&p), 1);
        w.hub.lie(&has, &at, wire);
        bob.tell();
        let most = Duration::from_millis(600);
        until("the host is asked", most, async || {
            !c.host.wants.lock().is_empty()
        })
        .await;
        // The look goes on, and so do its asks of the other one.
        secs(3).await;
        w.hub.clear();
        c.keyring.adopt(Arc::new(w.pp.context("bob", 1))).unwrap();
        until("the notice", most, async || held(&c, &me, &p) == 1).await;
        let asked = c.asked();
        let first = asked.iter().find(|a| a.name == at && a.of.is_some());
        assert_eq!(first.unwrap().of, Some(has), "turn {turn}");
    }
}

/// A member who gives a false notice, well-formed and first of all, delays the true one by no
/// round, whatever key it names; and is asked last from then on.
#[tokio::test(start_paused = true)]
async fn nf15_a_false_copy_ends_no_round() {
    for turn in 0..12 {
        let w = World::new().await;
        let ([o, liar], p, c) = two_members(&w).await;
        c.keyring.adopt(Arc::new(w.pp.context("bob", 1))).unwrap();
        if turn % 3 == 0 {
            // Both wait for his certificate, which the laptop has.
            c.certs.remove(&w.pp.bob.name);
            let cert = w.certs[2].data_wire().unwrap();
            w.hub.lie(&o.device(), &w.pp.bob.name, cert);
        }
        let mut bob = Hand::new(&w.hub, &w.pp.bob, &p);
        let me = w.pp.bob.device();
        let nobodys = me.clone().append("KEY").append("none");
        let forge = |seq: u64| {
            let at = Notice::name_of(&me, &gid_of(&p), seq);
            let content = Notice {
                device: me.clone(),
                gid: gid_of(&p),
                seq,
                prev: (seq > 1).then_some([1; 32]),
                names: absent(&w.pp.bob, 5..6),
            }
            .content();
            let locator = [&w.pp.bob.name, &nobodys][turn % 2];
            let wire = forged(&w.pp.mallory, locator, &at, &content);
            w.hub.lie(&liar.device(), &at, wire);
            at
        };
        let at = forge(1);
        let wire = bob.write(absent(&w.pp.bob, 0..1));
        bob.tell();
        // The false one is there first, whoever is asked first.
        sleep(Duration::from_millis(100)).await;
        w.hub.lie(&o.device(), &at, wire);
        let most = Duration::from_millis(1_200);
        until("the true one", most, async || held(&c, &me, &p) == 1).await;
        secs(20).await;
        for seq in 2..5 {
            let at = forge(seq);
            let wire = bob.write(absent(&w.pp.bob, 0..1));
            w.hub.lie(&o.device(), &at, wire);
            w.hub.clear();
            bob.tell();
            until("the next", most, async || held(&c, &me, &p) == seq).await;
            let asked = c.asked();
            let first = asked.iter().find(|a| a.name == at && a.of.is_some());
            assert_eq!(first.unwrap().of, Some(o.device()), "turn {turn}, {seq}");
        }
    }
}

/// A pause ends when something changed that may bring the answer, and not for more than four
/// changes a minute, however many there are.
#[tokio::test(start_paused = true)]
async fn nf15_a_change_ends_the_pauses() {
    let w = World::new().await;
    let (_members, p, c) = two_members(&w).await;
    c.keyring.adopt(Arc::new(w.pp.context("bob", 1))).unwrap();
    let mut bob = Hand::new(&w.hub, &w.pp.bob, &p);
    let bobs = n("/bob");
    let me = w.pp.bob.device();
    bob.say(absent(&w.pp.bob, 0..1));
    let looked = || c.asked_for(&me) > 0;
    let paused = async || {
        secs(150).await;
        w.hub.clear();
        until("a round", LONG, async || looked()).await;
        secs(9).await;
        w.hub.clear();
        secs(1).await;
        assert!(!looked(), "a pause");
    };
    paused().await;
    let most = Duration::from_millis(500);
    w.hub.route_up(&c.device(), &n("/elsewhere"));
    secs(1).await;
    assert!(!looked(), "nobody of the group is there");
    // The notice, behind a pause of 16 s.
    w.hub.find(&bobs);
    w.hub.route_up(&c.device(), &bobs);
    until("his notice", most, async || held(&c, &me, &p) == 1).await;
    // What it names, behind one of 64 s; told by whoever keeps the links' table.
    let gone = absent(&w.pp.bob, 0..1)[0].clone();
    let rounds = || {
        let of_it = c.asked().into_iter();
        of_it.filter(|a| a.name == gone && a.of.is_none()).count()
    };
    secs(240).await;
    w.hub.clear();
    until("a round", LONG, async || rounds() > 0).await;
    secs(20).await;
    w.hub.clear();
    c.notices.ways_changed();
    until("a round at once", most, async || rounds() > 0).await;
    // A path that comes and goes all the time.
    secs(120).await;
    w.hub.clear();
    for _ in 0..256 {
        w.hub.route_up(&c.device(), &bobs);
        secs(1).await;
    }
    let n = rounds();
    assert!((10..=20).contains(&n), "{n} rounds in 256 s");
}

/// A device tells what it has when a path to the group comes up, and so hears what it missed
/// at once; however often one comes and goes, once a second at most.
#[tokio::test(start_paused = true)]
async fn nf11_a_path_that_comes_up_is_told_at_once() {
    let w = World::new().await;
    let (o, p, pv) = group(&w, &[&w.pp.bob]).await;
    let c = w.device(&w.pp.carol).await;
    follows(&c, &p, &pv).await;
    secs(60).await;
    let me = c.device();
    w.hub.online(&me, false);
    let v = o.put(&pv, "a", b"1").await;
    o.notices.announced(&p).await.unwrap();
    // Right after one of hers, so that the next is a whole period away.
    w.hub.clear();
    w.hub.online(&me, true);
    until("her own", LONG, async || !w.hub.vectors(&me).is_empty()).await;
    w.hub.online(&me, false);
    let v2 = o.put(&pv, "b", b"2").await;
    o.notices.announced(&p).await.unwrap();
    w.hub.clear();
    w.hub.online(&me, true);
    w.hub.route_up(&me, &n("/elsewhere"));
    secs(1).await;
    assert!(w.hub.vectors(&me).is_empty(), "no path to the group");
    w.hub.route_up(&me, &p.owner);
    let most = Duration::from_millis(500);
    until("what she missed", most, async || {
        c.has(v.name()) && c.has(v2.name())
    })
    .await;
    secs(2).await;
    w.hub.clear();
    // More than the stream holds: any path may have come up.
    for _ in 0..30 {
        for _ in 0..10 {
            w.hub.route_up(&me, &crate::group_of(&p));
        }
        sleep(Duration::from_millis(100)).await;
    }
    let told = w.hub.vectors(&me).len();
    assert!((3..=5).contains(&told), "{told} times in 3 s");
}

fn ntc() -> NameComponent {
    NameComponent::keyword(Bytes::from_static(b"ntc"))
}

fn obj() -> NameComponent {
    NameComponent::keyword(Bytes::from_static(b"obj"))
}

#[tokio::test(start_paused = true)]
async fn nf3_a_fork_is_followed_down_to_where_it_began() {
    let w = World::new().await;
    let (_o, p, pv) = group(&w, &[&w.pp.bob]).await;
    let c = w.device(&w.pp.carol).await;
    follows(&c, &p, &pv).await;
    let mut old = Hand::new(&w.hub, &w.pp.bob, &p);
    let me = w.pp.bob.device();
    let mut at_10 = Bytes::new();
    for i in 0..20u32 {
        let wire = old.write(absent(&w.pp.bob, i..i + 1));
        if i == 9 {
            at_10 = wire;
        }
    }
    old.tell();
    until("1 to 20", LONG, async || c.log(&me, &p).len() == 20).await;
    assert!(c.notices.take_alerts().is_empty());
    let mut new = Hand::new(&w.hub, &w.pp.bob, &p).after(10, &at_10);
    for i in 100..111u32 {
        new.write(absent(&w.pp.bob, i..i + 1));
    }
    w.hub.clear();
    new.tell();
    until("the other branch", LONG, async || {
        c.log(&me, &p).len() == 31
    })
    .await;
    let by_digest: BTreeSet<Name> = (c.asked().into_iter())
        .filter(|a| a.name.has_prefix(&me) && a.name.components().last().unwrap().typ == 1)
        .map(|a| a.name)
        .collect();
    assert_eq!(by_digest.len(), 10, "11 to 20, each by its digest");
    let alerts = c.notices.take_alerts();
    let seqs: BTreeSet<u64> = (alerts.iter())
        .map(|NoticeAlert::Forked { device, seq }| {
            assert_eq!(*device, me);
            *seq
        })
        .collect();
    assert_eq!(seqs, (11..=20).collect());
}

/// `name` without an implicit digest.
fn bare(name: &Name) -> Name {
    Name::from_components((name.components().iter()).filter(|c| c.typ != 1).cloned())
}

/// The names of what `d` holds of others': notices, versions and pieces.
fn holdings(d: &Dev) -> BTreeSet<Name> {
    d.disks[0]
        .under(&n("/o"))
        .into_iter()
        .map(|(n, _)| bare(&n))
        .collect()
}

#[tokio::test(start_paused = true)]
async fn nf4_a_follower_killed_anywhere_asks_only_for_what_it_lacks() {
    let w = World::new().await;
    let (o, p, pv) = group(&w, &[&w.pp.bob, &w.pp.mallory]).await;
    let mut vs = vec![pv.clone()];
    for i in 0..3u8 {
        vs.push(o.put(&pv, &format!("d{i}"), &[i]).await);
        o.notices.announced(&p).await.unwrap();
    }
    // A removal whose value is in pieces.
    let mut b = body(&[&w.pp.bob]);
    b.scope = (0..40u8)
        .map(|i| Name::root().append([i; 16]).append(format!("{i:060}")))
        .collect();
    b.scope.push(Name::root());
    b.scope.sort();
    b.removes = vec![Removal {
        person: w.pp.mallory.person(),
        rid: [1; 16],
        cuts: Vec::new(),
    }];
    vs.push(o.change(&p, b).await);
    o.notices.announced(&p).await.unwrap();
    let mut step = 0;
    let mut between = 0;
    loop {
        let c = w.device(&w.pp.carol).await;
        c.die_after(step);
        c.notices.join(&p).await.unwrap();
        // Killed at that write, or done.
        let start = Instant::now();
        while !c.died() && start.elapsed() < Duration::from_secs(20) {
            sleep(Duration::from_millis(5)).await;
        }
        let died = c.died();
        let c = c.restart(None, false).await;
        let had = holdings(&c);
        w.hub.clear();
        c.notices.join(&p).await.unwrap();
        until("all of it, and in force", LONG, async || {
            let m = c.policy.members(&p).await.unwrap();
            vs.iter().all(|v| c.has(v.name())) && m.removed.contains(&w.pp.mallory.person())
        })
        .await;
        secs(120).await;
        for a in c.asked() {
            let again = had.contains(&bare(&a.name));
            assert!(!again, "killed after {step}: {} was held", a.name);
        }
        let whole = |x: &Name| x.components().iter().any(|c| c.value.as_ref() == b"piece");
        between += usize::from(had.iter().any(whole));
        assert_eq!(c.notices.status(&p).owed, 0, "killed after {step}");
        if !died {
            break;
        }
        step += 1;
    }
    assert!(
        step > 10 && between > 1,
        "{step} writes, {between} with pieces"
    );
}

#[tokio::test(start_paused = true)]
async fn nf5_the_newest_first_and_policy_before_data() {
    let w = World::new().await;
    let (o, p, pv) = group(&w, &[&w.pp.bob]).await;
    let mut lists = vec![vec![pv.clone()]];
    for i in 0..6u8 {
        let mut of = Vec::new();
        for j in 0..3u8 {
            of.push(o.put(&pv, &format!("d{i}{j}"), &[i, j]).await);
        }
        o.notices.announced(&p).await.unwrap();
        lists.push(of);
    }
    let v2 = o.change(&p, body(&[&w.pp.bob, &w.pp.carol])).await;
    o.notices.announced(&p).await.unwrap();
    lists.push(vec![v2.clone()]);
    let mut want: Vec<Name> = vec![v2.name().clone(), pv.name().clone()];
    for of in lists.iter().rev().filter(|of| of[0].keyword() == b"obj") {
        want.extend(of.iter().map(|v| v.name().clone()));
    }
    let me = o.device();
    let notices: Vec<Bytes> = (1..=lists.len() as u64)
        .map(|s| o.notice(&me, &p, s).unwrap())
        .collect();
    // A key packet of one reader, wanted by name, is not asked for ahead: its prefix would tell
    // whose it is.
    let packet = pv.name().clone().append("key").append([3u8; 16]);
    for wanted in [Vec::new(), vec![packet]] {
        let c = w.device(&w.pp.carol).await;
        w.hub.online(&c.device(), false);
        c.notices.join(&p).await.unwrap();
        {
            // Nothing is asked before every notice is in.
            let _turn = c.notices.inner.busy.lock().await;
            for wire in &notices {
                assert!(
                    c.notices
                        .inner
                        .accept_or_seek(&p, &me, wire.clone(), &None)
                        .await
                );
            }
            c.notices.want(&p, &wanted);
        }
        secs(1).await;
        let asked: Vec<Name> = (c.asked().into_iter())
            .filter(|a| a.of.is_none())
            .map(|a| Name::from_components(a.name.components()[..5].iter().cloned()))
            .collect();
        assert_eq!(asked, want);
        w.hub.clear();
    }
}

#[tokio::test(start_paused = true)]
async fn nf6_what_a_name_brings_is_checked_before_it_is_taken() {
    let w = World::new().await;
    let (o, p, pv) = group(&w, &[&w.pp.bob, &w.pp.mallory]).await;
    let (_, qv) = o.create("other", &[&w.pp.bob]).await;
    let b = w.device(&w.pp.bob).await;
    let c = w.device(&w.pp.carol).await;
    follows(&c, &p, &pv).await;
    let mut h = Hand::new(&w.hub, &w.pp.bob, &p);
    // The digest is right, the policy another one.
    let other = b.put(&qv, "x", b"x").await;
    let other = b.objects.store().fetch(other.name()).unwrap().unwrap();
    // The digest is right, the octets are no version.
    let junk = w.pp.bob.data(
        absent(&w.pp.bob, 9..10)[0].get_prefix(5).name().clone(),
        b"junk",
    );
    let bad = [publish(&w.hub, &other), publish(&w.hub, &junk)];
    h.say(bad.to_vec());
    until("asked", LONG, async || {
        bad.iter().all(|n| c.asked_for(n) > 0)
    })
    .await;
    secs(600).await;
    for n in &bad {
        assert_eq!(c.asked_for(n), 1, "refused for good");
        let c5 = Name::from_components(n.components()[..5].iter().cloned());
        assert!(!c.has(&c5));
    }

    // A forgery at a bare name: the name is asked for all the same. Bob's data names a policy
    // version nobody has told of.
    let phone = w.device(&w.pp.phone).await;
    phone
        .policy
        .admit(o.objects.store().fetch(pv.name()).unwrap().unwrap())
        .await
        .unwrap();
    let v2 = phone.change(&p, body(&[&w.pp.bob, &w.pp.mallory])).await;
    let genuine = phone.objects.store().fetch(v2.name()).unwrap().unwrap();
    w.hub.online(&phone.device(), false);
    let content = Data::decode(genuine.clone())
        .unwrap()
        .content()
        .unwrap()
        .clone();
    let copy = forged(&w.pp.mallory, &w.pp.phone.name, v2.name(), &content);
    w.hub.cache(v2.name(), copy);
    b.policy.admit(genuine.clone()).await.unwrap();
    let v = b.put(&v2, "y", b"y").await;
    let wire = b.objects.store().fetch(v.name()).unwrap().unwrap();
    h.say(vec![publish(&w.hub, &wire)]);
    until("asked more than once", LONG, async || {
        c.asked_for(v2.name()) > 4
    })
    .await;
    assert!(!c.has(v2.name()) && c.has(v.name()) && !c.valid(&v).await);
    w.hub.cache(v2.name(), genuine);
    until("it counts", LONG, async || c.valid(&v).await).await;
}

/// `/bob`'s phone after its key was replaced: `old` is revoked, and `new` signs on.
async fn rekeyed(w: &World, c: &Dev) -> Key {
    let new = Key::new("/bob/member/phone/KEY/3", 23);
    c.adopt(w.pp.revoking("bob", 2, &w.pp.bob, &[]));
    c.certs
        .insert(new.certified(w.pp.root("bob"), 1, FAR).await);
    new
}

/// The first notice of a replaced key was lost at the first look: it is asked for all the same,
/// not number 1 for ever.
#[tokio::test(start_paused = true)]
async fn nf2_a_device_with_a_new_key_is_followed_on() {
    let w = World::new().await;
    let (_o, p, pv) = group(&w, &[&w.pp.bob]).await;
    let c = w.device(&w.pp.carol).await;
    follows(&c, &p, &pv).await;
    let me = w.pp.bob.device();
    let mut h = Hand::new(&w.hub, &w.pp.bob, &p);
    let mut end = Bytes::new();
    for i in 0..3 {
        end = h.say(absent(&w.pp.bob, i..i + 1));
    }
    until("the old key's", LONG, async || held(&c, &me, &p) == 3).await;
    let new = rekeyed(&w, &c).await;
    let at = Notice::name_of(&me, &gid_of(&p), 4);
    w.hub.lose(&at);
    let mut h = Hand::new(&w.hub, &new, &p).after(3, &end);
    h.say(absent(&w.pp.bob, 3..4));
    secs(10).await;
    w.hub.find(&at);
    until("the new key's", LONG, async || held(&c, &me, &p) == 4).await;
}

/// Whoever joins only after a key was replaced finds the new key's notices too: number 1, by the
/// old one, never counts.
#[tokio::test(start_paused = true)]
async fn nf2_a_newcomer_finds_a_device_with_a_new_key() {
    let w = World::new().await;
    let (_o, p, pv) = group(&w, &[&w.pp.bob]).await;
    let me = w.pp.bob.device();
    let end = Hand::new(&w.hub, &w.pp.bob, &p).write(absent(&w.pp.bob, 0..1));
    let c = w.device(&w.pp.carol).await;
    let new = rekeyed(&w, &c).await;
    follows(&c, &p, &pv).await;
    let at = Notice::name_of(&me, &gid_of(&p), 2);
    w.hub.lose(&at);
    let mut h = Hand::new(&w.hub, &new, &p).after(1, &end);
    h.say(absent(&w.pp.bob, 3..4));
    secs(10).await;
    w.hub.find(&at);
    // The phone goes on telling its number, as a device does; the owner's laptop, which has the
    // old key's only, tells a lower one.
    until("the new key's", LONG, async || {
        h.tell();
        held(&c, &me, &p) == 2
    })
    .await;
}

/// Four notices a thief signed at one number take no place from the genuine one once its key is
/// revoked.
#[tokio::test(start_paused = true)]
async fn nf2_a_revoked_key_fills_no_number() {
    let w = World::new().await;
    let (_o, p, pv) = group(&w, &[&w.pp.bob]).await;
    let c = w.device(&w.pp.carol).await;
    follows(&c, &p, &pv).await;
    let me = w.pp.bob.device();
    let mut h = Hand::new(&w.hub, &w.pp.bob, &p);
    let end = h.say(absent(&w.pp.bob, 0..1));
    until("the first", LONG, async || held(&c, &me, &p) == 1).await;
    for i in 0..4 {
        let mut thief = Hand::new(&w.hub, &w.pp.bob, &p).after(1, &end);
        let wire = thief.write(absent(&w.pp.bob, 10 + i..11 + i));
        let r = c.notices.inner.accept(&p, &me, &wire, &None).await;
        assert!(matches!(r, Ok(crate::follow::Took::Yes)));
    }
    let new = rekeyed(&w, &c).await;
    secs(5).await;
    let mut h = Hand::new(&w.hub, &new, &p).after(1, &end);
    let second = h.write(absent(&w.pp.bob, 20..21));
    h.say(absent(&w.pp.bob, 21..22));
    let store = c.objects.store();
    let full = publish(&w.hub, &second);
    until("the genuine one", LONG, async || {
        held(&c, &me, &p) == 3 && store.fetch(&full).unwrap().is_some()
    })
    .await;
}

/// One vector full of invented names keeps nobody waiting for good: each is looked at in turn.
#[tokio::test(start_paused = true)]
async fn nf3_invented_devices_starve_no_new_one() {
    let w = World::new().await;
    let (_o, p, pv) = group(&w, &[&w.pp.bob]).await;
    let c = w.device(&w.pp.carol).await;
    follows(&c, &p, &pv).await;
    let invented: Vec<(Name, u64)> = (0..40)
        .map(|i| (n("/bob").append(format!("a{i:02}")), 1))
        .collect();
    w.hub.shout(&p, &invented);
    secs(1).await;
    let b = w.device(&w.pp.bob).await;
    follows(&b, &p, &pv).await;
    b.put(&pv, "a", b"a").await;
    until("Bob's phone", LONG, async || held(&c, &b.device(), &p) == 1).await;
}

/// A version's KeyLocator is what its sender wrote: it makes nobody ask for another person's
/// trust context or versions.
#[tokio::test(start_paused = true)]
async fn nf5_a_locator_makes_nobody_ask_elsewhere() {
    let w = World::new().await;
    let (_o, p, pv) = group(&w, &[&w.pp.bob]).await;
    let (b, c) = (w.device(&w.pp.bob).await, w.device(&w.pp.carol).await);
    follows(&b, &p, &pv).await;
    follows(&c, &p, &pv).await;
    w.hub.online(&b.device(), false);
    let word = |w: &'static [u8]| NameComponent::keyword(Bytes::from_static(w));
    let context = n("/mallory").append_component(word(b"trust-context"));
    let version = absent(&w.pp.mallory, 0..1)[0].clone();
    let version = Name::from_components(version.components()[..5].iter().cloned());
    let locators = [context.clone().append_version(1), version.clone()];
    let mut names = Vec::new();
    for (i, l) in locators.iter().enumerate() {
        let v = b.put(&pv, &format!("x{i}"), b"x").await;
        let wire = b.objects.store().fetch(v.name()).unwrap().unwrap();
        let content = Data::decode(wire).unwrap().content().unwrap().clone();
        let copy = forged(&w.pp.bob, l, v.name(), &content);
        let _ = c.policy.admit(copy.clone()).await;
        names.push(publish(&w.hub, &copy));
    }
    Hand::new(&w.hub, &w.pp.bob, &p).say(names.clone());
    until("the copies", LONG, async || {
        names.iter().all(|x| c.asked_for(x) > 0)
    })
    .await;
    secs(60).await;
    assert_eq!(c.asked_for(&version), 0);
    let wants = c.host.wants.lock();
    assert!(wants.iter().all(|(x, _)| !x.has_prefix(&context)));
}

/// A certificate is good only while its issuer's is: a CA whose own has ended needs another.
#[tokio::test(start_paused = true)]
async fn nf7_a_good_certificate_has_a_good_issuer() {
    let w = World::new().await;
    let c = w.device(&w.pp.carol).await;
    let ca = Key::new("/bob/KEY/ca", 61);
    let root = w.pp.root("bob");
    let key = Key::new("/bob/member/new/KEY/1", 62);
    c.certs.insert(key.certified(&ca, 1, FAR).await);
    c.certs.insert(ca.certified(root, 1, 5_000).await);
    let good = || c.notices.inner.has_good(&key.name);
    assert!(!good(), "the CA's has ended");
    c.certs.insert(ca.certified(root, 2, FAR).await);
    assert!(good());
}

#[tokio::test(start_paused = true)]
async fn nf6_a_pending_version_stays_owed() {
    let w = World::new().await;
    let (o, p, pv) = group(&w, &[&w.pp.bob]).await;
    let without = vec![w.pp.bob2.name.clone()];
    let opts = Opts {
        without,
        ..Opts::default()
    };
    let c = w.device_with(&w.pp.carol, opts).await;
    follows(&c, &p, &pv).await;
    // The owner names a version of Bob's laptop, whose certificate nobody gives.
    let b = w.device(&w.pp.bob2).await;
    follows(&b, &p, &pv).await;
    w.hub.online(&b.device(), false);
    let v = b.put(&pv, "a", b"a").await;
    let wire = b.objects.store().fetch(v.name()).unwrap().unwrap();
    let full = publish(&w.hub, &wire);
    let last = held(&o, &o.device(), &p);
    let end = o.notice(&o.device(), &p, last).unwrap();
    w.hub.online(&o.device(), false);
    let mut h = Hand::new(&w.hub, &o.key, &p).after(last, &end);
    h.say(vec![full.clone()]);
    until("asked again", LONG, async || c.asked_for(v.name()) > 2).await;
    assert!(c.notices.status(&p).owed > 0 && !c.has(v.name()));
    // Bob's laptop is back, and gives its certificate.
    w.hub.online(&b.device(), true);
    b.put(&pv, "b", b"b").await;
    until("it counts", LONG * 3, async || c.valid(&v).await).await;
}

/// What arrives meanwhile neither starts an ask in flight again nor ends its pause: a
/// certificate nobody gives would take every place its person has.
#[tokio::test(start_paused = true)]
async fn nf6_arrivals_ask_nothing_twice() {
    let w = World::new().await;
    let (o, p, pv) = group(&w, &[&w.pp.bob]).await;
    let opts = Opts {
        without: vec![w.pp.bob2.name.clone()],
        ..Opts::default()
    };
    let c = w.device_with(&w.pp.carol, opts).await;
    let (b, lost) = (w.device(&w.pp.bob).await, w.device(&w.pp.bob2).await);
    follows(&c, &p, &pv).await;
    follows(&b, &p, &pv).await;
    follows(&lost, &p, &pv).await;
    w.hub.online(&lost.device(), false);
    let v = lost.put(&pv, "a", b"a").await;
    let wire = lost.objects.store().fetch(v.name()).unwrap().unwrap();
    let _ = c.policy.admit(wire).await;
    c.notices.want(&p, &[]);
    until("asked for", LONG, async || c.asked_for(&w.pp.bob2.name) > 0).await;
    for i in 0..40u32 {
        o.put(&pv, &format!("o{i}"), b"o").await;
        sleep(Duration::from_millis(200)).await;
    }
    let open = c.notices.inner.st.lock().asks.of(&n("/bob"));
    assert!(open <= 1, "{open} asks for one certificate");
    let of_bob = b.put(&pv, "b", b"b").await;
    until("Bob's other version", Duration::from_secs(20), async || {
        c.valid(&of_bob).await
    })
    .await;
}

/// A store that says yes and keeps nothing is asked for with pauses, not as fast as others
/// answer.
#[tokio::test(start_paused = true)]
async fn nf6_a_store_that_keeps_nothing_is_asked_for_with_pauses() {
    let w = World::new().await;
    let (_o, p, pv) = group(&w, &[&w.pp.bob]).await;
    let (b, c) = (w.device(&w.pp.bob).await, w.device(&w.pp.carol).await);
    follows(&b, &p, &pv).await;
    follows(&c, &p, &pv).await;
    let of = n("/bob").append_component(NameComponent::keyword(Bytes::from_static(b"obj")));
    c.disks[0].swallow(&of);
    let first = b.put(&pv, "a", b"a").await;
    b.put(&pv, "b", b"b").await;
    until("asked for", LONG, async || c.asked_for(first.name()) > 0).await;
    secs(5).await;
    let n = c.asked_for(first.name());
    assert!(n < 20, "{n} asks in five seconds");
}

/// A well-formed forgery at a bare name, by a key nobody has, waits for its certificate; the
/// members are asked all the same.
#[tokio::test(start_paused = true)]
async fn nf6_a_forgery_that_waits_hides_no_genuine_copy() {
    let w = World::new().await;
    let (o, p, pv) = group(&w, &[&w.pp.bob]).await;
    let opts = Opts {
        hold: true,
        ..Opts::default()
    };
    let b = w.device_with(&w.pp.bob, opts).await;
    follows(&b, &p, &pv).await;
    let wire = |v: &VersionName| b.objects.store().fetch(v.name()).unwrap().unwrap();
    let first = b.put(&pv, "a", b"a").await;
    let second = b.put(&pv, "a2", b"b").await;
    let genuine = wire(&first);
    o.policy.admit(genuine.clone()).await.unwrap();
    w.hub.online(&b.device(), false);
    let content = Data::decode(genuine).unwrap().content().unwrap().clone();
    let nobody = b.device().append("KEY").append("none");
    let lie = forged(&w.pp.mallory, &nobody, first.name(), &content);
    w.hub.cache(first.name(), lie);
    let c = w.device(&w.pp.carol).await;
    follows(&c, &p, &pv).await;
    // Only the later one is announced: the earlier is known by its bare name.
    let full = publish(&w.hub, &wire(&second));
    Hand::new(&w.hub, &w.pp.bob, &p).say(vec![full]);
    until("the later one", LONG, async || c.has(second.name())).await;
    until("the genuine one", LONG, async || c.valid(&first).await).await;
}

/// Contexts whose members' data needs a certificate that has not ended.
fn lists_roles(w: &World, d: &Dev, p: &str, version: u64) {
    d.adopt(w.pp.context(p, version).with_data_requires_cut("member"));
}

#[tokio::test(start_paused = true)]
async fn nf6_a_lapsed_key_s_versions_are_fetched_once() {
    let w = World::new().await;
    let (o, p, pv) = group(&w, &[&w.pp.mallory]).await;
    let c = w.device(&w.pp.carol).await;
    follows(&c, &p, &pv).await;
    lists_roles(&w, &c, "mallory", 2);
    let root = w.pp.root("mallory");
    c.certs.insert(w.pp.mallory.certified(root, 1, 5_000).await);
    let m = w.device(&w.pp.mallory).await;
    let mut names = Vec::new();
    for i in 0..100u32 {
        let v = m.put(&pv, &format!("m{i}"), &i.to_be_bytes()).await;
        let wire = m.objects.store().fetch(v.name()).unwrap().unwrap();
        names.push(publish(&w.hub, &wire));
    }
    w.hub.online(&m.device(), false);
    let last = held(&o, &o.device(), &p);
    let end = o.notice(&o.device(), &p, last).unwrap();
    w.hub.online(&o.device(), false);
    let mut h = Hand::new(&w.hub, &o.key, &p).after(last, &end);
    h.write(names[..50].to_vec());
    h.write(names[50..].to_vec());
    h.tell();
    secs(900).await;
    for x in &names {
        assert_eq!(c.asked_for(x), 1, "{x}");
    }
}

/// Certificates of `key` that prove nothing: under a bad signature of `root`, naming an issuer
/// nobody has, and self-issued, each with the key's own public key.
async fn forgeries(key: &Key, root: &Key) -> Vec<Bytes> {
    let absent = Key::new(&format!("{}/KEY/none", key.person()), 77);
    let wrong = Key {
        name: root.name.clone(),
        seed: 78,
    };
    let mut out = Vec::new();
    for (i, by) in [&wrong, &absent, key].into_iter().enumerate() {
        let c = key.certified(by, 90 + i as u64, FAR).await;
        out.push(c.data_wire().unwrap());
    }
    out
}

fn is_forgery(c: &Certificate) -> bool {
    let v = c.name.components().last().unwrap().as_version().unwrap();
    v >= 90
}

#[tokio::test(start_paused = true)]
async fn nf7_a_forged_certificate_hides_no_genuine_one() {
    let w = World::new().await;
    let (o, p, pv) = group(&w, &[&w.pp.bob, &w.pp.mallory]).await;
    let root_laptop = o.device();
    let b = w.device(&w.pp.bob).await;
    let phone = w.device(&w.pp.phone).await;
    for d in [&b, &phone] {
        follows(d, &p, &pv).await;
    }
    // The laptop has both certificates among its packets, and has announced here.
    for k in [&w.pp.bob, &w.pp.phone] {
        let c = o.certs.get_vouched(&k.name).unwrap();
        o.objects.store().insert(c.data_wire().unwrap()).unwrap();
    }
    b.put(&pv, "a", b"a").await;
    phone.fresh(&p);
    let mut change = body(&[&w.pp.bob]);
    change.removes = vec![Removal {
        person: w.pp.mallory.person(),
        rid: [1; 16],
        cuts: Vec::new(),
    }];
    let r = phone.change(&p, change).await;
    until("the laptop has both", LONG, async || {
        held(&o, &b.device(), &p) > 0 && o.has(r.name())
    })
    .await;
    for kind in 0..3 {
        let without = vec![w.pp.bob.name.clone(), w.pp.phone.name.clone()];
        let opts = Opts {
            without,
            ..Opts::default()
        };
        let c = w.device_with(&w.pp.carol, opts).await;
        for k in [&w.pp.bob, &w.pp.phone] {
            let lie = forgeries(k, w.pp.root_of(k)).await.swap_remove(kind);
            w.hub.lie(&k.device(), &k.name, lie);
        }
        c.notices.join(&p).await.unwrap();
        until("Bob's notice, and the removal", LONG, async || {
            let m = c.policy.members(&p).await.unwrap();
            held(&c, &b.device(), &p) > 0 && m.removed.contains(&w.pp.mallory.person())
        })
        .await;
        for k in [&w.pp.bob, &w.pp.phone] {
            let of = c.certs.all(&k.name);
            assert!(!of.is_empty() && !of.iter().any(is_forgery), "{kind}");
            let mut kept = c.objects.store().held(&k.name).into_iter();
            assert!(kept.any(|x| x.has_prefix(&of[0].name)), "given to others");
        }
        assert!(
            c.asked().iter().all(|a| a.of != Some(c.device())),
            "nobody asks itself"
        );
        drop(c);
        secs(1).await;
    }
    let _ = root_laptop;
}

#[tokio::test(start_paused = true)]
async fn nf7_a_notice_of_a_key_nobody_has_is_dropped_after_one_round() {
    let w = World::new().await;
    let (_o, p, pv) = group(&w, &[&w.pp.bob]).await;
    let c = w.device(&w.pp.carol).await;
    follows(&c, &p, &pv).await;
    let me = w.pp.bob.device();
    let nobody = Key {
        name: me.clone().append("KEY").append("none"),
        seed: 66,
    };
    let mut h = Hand::new(&w.hub, &nobody, &p);
    h.say(absent(&w.pp.bob, 0..1));
    until("asked for its certificate", LONG, async || {
        c.asked_for(&nobody.name) > 0
    })
    .await;
    secs(60).await;
    assert!(c.log(&me, &p).is_empty());
    let sources = c.asked_for(&nobody.name);
    let looks = c.asked_for(&me.clone().append_component(ntc()));
    assert!(
        sources <= looks * 2,
        "one round per look: {sources} for {looks}"
    );
    assert!(c.notices.inner.st.lock().asks.idle());
    // The genuine one is had all the same.
    let mut h = Hand::new(&w.hub, &w.pp.bob, &p);
    h.say(absent(&w.pp.bob, 0..1));
    until("the genuine one", LONG, async || held(&c, &me, &p) == 1).await;
}

#[tokio::test(start_paused = true)]
async fn nf7_a_marked_key_s_genuine_certificate_is_kept() {
    let w = World::new().await;
    let (_o, p, pv) = group(&w, &[&w.pp.bob]).await;
    let (b, c) = (w.device(&w.pp.bob).await, w.device(&w.pp.carol).await);
    follows(&b, &p, &pv).await;
    follows(&c, &p, &pv).await;
    let v = b.put(&pv, "a", b"a").await;
    until("it counts", LONG, async || c.valid(&v).await).await;
    let mut c = c;
    c.certs = Arc::new(CertCache::new());
    c.certs.insert(w.certs[0].clone());
    let root = w.pp.root("bob");
    let lie = forgeries(&w.pp.bob, root).await.swap_remove(1);
    let c = c.restart(None, false).await;
    // Its store gave the certificate back; this case is about one it must ask for.
    c.certs.remove(&w.certs[2].name);
    set_clock(5_000);
    c.validator.suspect(&w.pp.bob.name, 4_000).unwrap();
    w.hub.lie(&b.device(), &w.pp.bob.name, lie);
    c.notices.join(&p).await.unwrap();
    until("asked for", LONG, async || c.asked_for(&w.pp.bob.name) > 0).await;
    w.hub
        .lie(&b.device(), &w.pp.bob.name, w.certs[2].data_wire().unwrap());
    until("kept", LONG * 5, async || {
        let of = c.certs.all(&w.pp.bob.name);
        !of.is_empty() && !of.iter().any(is_forgery)
    })
    .await;
    secs(60).await;
    assert!(!c.certs.all(&w.pp.bob.name).is_empty());
}

#[tokio::test(start_paused = true)]
async fn nf8_a_reader_tells_nothing() {
    let w = World::new().await;
    let (o, p, pv) = group(&w, &[&w.pp.bob]).await;
    let (b, c) = (w.device(&w.pp.bob).await, w.device(&w.pp.carol).await);
    follows(&b, &p, &pv).await;
    follows(&c, &p, &pv).await;
    let big = vec![7u8; 5_000];
    let v = o.put(&pv, "big", &big).await;
    until("the version", LONG, async || c.has(v.name())).await;
    c.objects.value(&v, Some(&c.notices.net(&p))).await.unwrap();
    let piece = |d: &Dev| {
        let of = d.objects.store().held(&v.object_prefix());
        let is = |n: &Name| n.components().iter().any(|c| c.value.as_ref() == b"piece");
        of.into_iter().find(is).unwrap()
    };
    let cert = c.certs.get_vouched(&w.pp.laptop.name).unwrap();
    c.objects.store().insert(cert.data_wire().unwrap()).unwrap();
    let ctx =
        n("/o").append_component(NameComponent::keyword(Bytes::from_static(b"trust-context")));
    let context = DataBuilder::new(ctx.clone().append_version(1), b"c").sign_digest_sha256();
    c.objects.store().insert(context.clone()).unwrap();
    b.objects.store().insert(context).unwrap();
    let ask = |name: Name| Interest::decode(InterestBuilder::new(name).build()).unwrap();
    let names = |d: &Dev| {
        vec![
            Notice::name_of(&o.device(), &gid_of(&p), 1),
            v.name().clone(),
            d.full(&v),
            piece(&c),
            w.pp.laptop.name.clone(),
            (*cert.name).clone(),
            ctx.clone(),
        ]
    };
    let answers = |d: &Dev| {
        let mut out: Vec<bool> = (names(d).iter())
            .map(|x| {
                let i = ask(copy_ask(&d.device(), x));
                d.notices.answer(&i).is_some()
            })
            .collect();
        let own = Notice::name_of(&d.device(), &gid_of(&p), 1);
        out.push(d.notices.answer(&ask(own)).is_some());
        out
    };
    assert_eq!(answers(&c), [false; 8], "a reader");
    // Bob announces in another collection: still nothing of this one.
    let (q, _) = b.create("own", &[]).await;
    b.notices.announced(&q).await.unwrap();
    assert_eq!(answers(&b), [false; 8], "announced elsewhere");
    // Once it announced here, all it holds of this one.
    until("the version", LONG, async || b.has(v.name())).await;
    b.objects.value(&v, Some(&b.notices.net(&p))).await.unwrap();
    // Also the certificate it never had to look for.
    b.put(&pv, "mine", b"m").await;
    b.notices.announced(&p).await.unwrap();
    assert_eq!(answers(&b), [true; 8]);
    // Of what it holds beside, nothing.
    let elsewhere = b
        .objects
        .store()
        .held(&n("/bob").append_component(NameComponent::keyword(Bytes::from_static(b"pol"))));
    assert!(!elsewhere.is_empty());
    let guest = w.pp.carol.name.clone();
    let i = ask(copy_ask(&b.device(), &guest));
    assert!(b.notices.answer(&i).is_none(), "Carol signed nothing here");
    // A vector naming the reader makes it send nothing.
    secs(60).await;
    w.hub.clear();
    w.hub.shout(&p, &[(c.device(), 9)]);
    secs(60).await;
    assert_eq!(c.asked(), Vec::new());
}

#[tokio::test(start_paused = true)]
async fn nf9_joining_and_leaving() {
    let w = World::new().await;
    let (o, p, pv) = group(&w, &[&w.pp.bob]).await;
    let c = w.device(&w.pp.carol).await;
    let local = PolicyId {
        owner: n("/localhost/nfd"),
        pid: p.pid.clone(),
    };
    assert_reason(c.notices.join(&local).await, NextStep::FixRequest, 97);
    follows(&c, &p, &pv).await;
    let v = o.put(&pv, "a", b"a").await;
    until("the version", LONG, async || c.has(v.name())).await;
    // A number only claimed is never passed on (G2).
    w.hub
        .shout(&p, &[(w.pp.bob.device(), 77), (o.device(), 88)]);
    secs(60).await;
    for e in w.hub.vectors(&c.device()).into_iter().flatten() {
        let held = held(&c, &e.name, &p);
        assert!(e.seq <= held && held > 0, "{} {} of {held}", e.name, e.seq);
    }
    // A policy version the owner named that nobody has.
    let last = held(&c, &o.device(), &p);
    let end = c.notice(&o.device(), &p, last).unwrap();
    w.hub.online(&o.device(), false);
    let lost = v_named_pol(&pv);
    let mut h = Hand::new(&w.hub, &o.key, &p).after(last, &end);
    h.say(vec![lost.clone()]);
    until("counted", LONG, async || {
        c.notices.status(&p).policy_missing == 1
    })
    .await;
    let st = c.notices.status(&p);
    assert!((st.devices, st.owed, st.on_hold) == (1, 1, false), "{st:?}");
    // A hold shows, and `leave` ends the asking and keeps what is held.
    let k = &w.pp.phone;
    c.adopt(w.pp.revoking("o", 2, k, &[lost]));
    until("on hold", LONG, async || c.notices.status(&p).on_hold).await;
    c.notices.leave(&p).await;
    secs(10).await;
    w.hub.clear();
    secs(600).await;
    assert_eq!(c.asked(), Vec::new());
    assert!(w.hub.vectors(&c.device()).is_empty());
    assert!(c.has(v.name()) && held(&c, &o.device(), &p) == last + 1);
    assert_reason(c.notices.announced(&p).await, NextStep::FixLocal, 96);
}

/// A policy version's full name that nobody has, beside `pv`.
fn v_named_pol(pv: &VersionName) -> Name {
    let c = pv.name().components();
    Name::from_components(c[..c.len() - 1].iter().cloned())
        .append_component(NameComponent::new(162, Bytes::from_static(&[9; 32])))
        .append_implicit_digest([9; 32])
}

#[tokio::test(start_paused = true)]
async fn nf9_what_open_and_join_refuse() {
    let w = World::new().await;
    let (o, p, pv) = group(&w, &[&w.pp.bob]).await;
    let c = w.device(&w.pp.carol).await;
    follows(&c, &p, &pv).await;
    // A second one on the same store.
    let second = Notices::open(
        Arc::clone(&c.policy),
        Arc::clone(&c.objects),
        Arc::new(c.key.signer()),
        Arc::clone(&c.validator),
        other_net(),
        nowhere(),
        Arc::new(ndn_sync::MemoryStore::new()),
        Arc::clone(&c.host) as Arc<dyn crate::Contexts>,
        c.device(),
        crate::Config::default(),
    );
    assert_reason(second.await, NextStep::FixLocal, 96);
    // One that accepts a signature without an anchor.
    c.notices.close().await.unwrap();
    let open = ndn_security::Validator::new(ndn_security::TrustSchema::hierarchical());
    let open = open.accept_signed();
    let lax = Notices::open(
        Arc::clone(&c.policy),
        Arc::clone(&c.objects),
        Arc::new(c.key.signer()),
        Arc::new(open),
        other_net(),
        nowhere(),
        Arc::new(ndn_sync::MemoryStore::new()),
        Arc::clone(&c.host) as Arc<dyn crate::Contexts>,
        c.device(),
        crate::Config::default(),
    );
    assert_reason(lax.await, NextStep::FixLocal, 96);
    // A damaged record is named.
    let c = c.restart(None, false).await;
    let at = c.disks[2].under(&n("/localhost/ndn-notice/dev"));
    assert_eq!(at.len(), 1, "the laptop was heard");
    c.disks[2].put(at[0].0.clone(), Bytes::from_static(b"?"));
    let e = c.notices.join(&p).await.unwrap_err();
    assert!(e.why.contains(&at[0].0.to_string()), "{}", e.why);
    assert_reason(Err::<(), _>(e), NextStep::FixLocal, 96);
    let _ = o;
}

fn other_net() -> ndn_object::Net {
    let (_face, handle) = ndn_face_local::InProcFace::new(ndn_transport::FaceId(9), 8);
    let conn = ndn_app::InProcConnection::new(handle);
    ndn_object::Net::new(ndn_app::Node::from_connection(Arc::new(conn)), ASK)
}

fn nowhere() -> Arc<dyn ndn_app::Connection> {
    let (_face, handle) = ndn_face_local::InProcFace::new(ndn_transport::FaceId(9), 8);
    Arc::new(ndn_app::InProcConnection::new(handle))
}

#[tokio::test(start_paused = true)]
async fn nf9_no_name_outside_its_place_is_asked_for() {
    let w = World::new().await;
    let o = w.device(&w.pp.laptop).await;
    let c = w.device(&w.pp.carol).await;
    let id = oid(&n("/o"), "photos");
    let p = PolicyId {
        owner: n("/o"),
        pid: id.pid(),
    };
    c.notices.join(&p).await.unwrap();
    // While no version of it is held only its owner is heard.
    let mut h = Hand::new(&w.hub, &w.pp.bob, &p);
    h.say(absent(&w.pp.bob, 0..1));
    secs(30).await;
    assert_eq!(c.asked(), Vec::new());
    // A KeyLocator outside the device, and an issuer outside its person's namespace: what is
    // looked at once Bob is known.
    let me = w.pp.bob.device();
    let outside = Key {
        name: w.pp.mallory.name.clone(),
        seed: w.pp.mallory.seed,
    };
    let odd = Notice {
        device: me.clone(),
        gid: gid_of(&p),
        seq: 1,
        prev: None,
        names: absent(&w.pp.bob, 0..1),
    };
    w.hub.cache(&odd.name(), outside.notice(&odd));
    // Neither its own certificate nor Mallory's is here: both would have to be asked for.
    for i in [2, 6] {
        c.certs.remove(&w.certs[i].name);
    }
    let issued = w.pp.bob.certified(&w.pp.mallory, 5, FAR).await;
    w.hub.lie(&me, &w.pp.bob.name, issued.data_wire().unwrap());
    let (_, pv) = o.create("photos", &[&w.pp.bob]).await;
    until("the policy", LONG, async || c.has(pv.name())).await;
    h.tell();
    secs(30).await;
    assert!(c.asked_for(&me.clone().append_component(ntc())) > 0);
    let mut h = Hand::new(&w.hub, &w.pp.bob, &p);
    h.say(absent(&w.pp.bob, 0..1));
    until("its certificate is asked for", LONG, async || {
        c.asked_for(&w.pp.bob.name) > 0
    })
    .await;
    secs(30).await;
    assert_eq!(c.asked_for(&n("/mallory")), 0);
    assert!(c.log(&me, &p).is_empty());
}

#[tokio::test(start_paused = true)]
async fn nf10_a_renewed_certificate_is_found_past_the_old_one_s_end() {
    let w = World::new().await;
    let (o, p, pv) = group(&w, &[&w.pp.bob]).await;
    let b = w.device(&w.pp.bob).await;
    let root = w.pp.root("bob");
    let ended = w.pp.bob.certified(root, 1, 5_000).await;
    let renewed = w.pp.bob.certified(root, 2, FAR).await;
    // Everyone's context lists the role; Carol and the laptop hold the certificate that ends.
    let c = w.device(&w.pp.carol).await;
    follows(&b, &p, &pv).await;
    follows(&c, &p, &pv).await;
    let v = b.put(&pv, "a", b"a").await;
    until("it counts", LONG, async || c.valid(&v).await).await;
    c.notices.take_changed();
    for d in [&o, &b, &c] {
        lists_roles(&w, d, "bob", 2);
    }
    for d in [&o, &c] {
        d.certs.remove(&w.certs[2].name);
        d.certs.insert(ended.clone());
    }
    let changed = std::cell::RefCell::new(Vec::new());
    until("told that it no longer counts", LONG, async || {
        if let Changed::These(x) = c.notices.take_changed() {
            changed.borrow_mut().extend(x);
        }
        !changed.borrow().is_empty() && !c.valid(&v).await
    })
    .await;
    // Bob renews under the same key; the first source gives the old one still.
    w.hub
        .lie(&b.device(), &w.pp.bob.name, ended.data_wire().unwrap());
    b.certs.insert(renewed.clone());
    b.notices.renewed().await.unwrap();
    o.objects
        .store()
        .insert(renewed.data_wire().unwrap())
        .unwrap();
    until("it counts again", LONG * 3, async || c.valid(&v).await).await;
    let next = b.put(&pv, "a", b"b").await;
    until("the next notice", LONG, async || c.valid(&next).await).await;
}

#[tokio::test(start_paused = true)]
async fn nf10_a_new_ca_s_certificate_is_fetched_with_its_issuer() {
    let w = World::new().await;
    let (_o, p, pv) = group(&w, &[&w.pp.bob]).await;
    let root = w.pp.root("bob");
    let (ca1, ca2) = (Key::new("/bob/KEY/ca1", 81), Key::new("/bob/KEY/ca2", 82));
    let (b, c) = (w.device(&w.pp.bob).await, w.device(&w.pp.carol).await);
    // Carol knows the phone through the old CA.
    c.certs.remove(&w.certs[2].name);
    c.certs.insert(ca1.certified(root, 1, FAR).await);
    c.certs.insert(w.pp.bob.certified(&ca1, 1, FAR).await);
    follows(&b, &p, &pv).await;
    follows(&c, &p, &pv).await;
    let v = b.put(&pv, "a", b"a").await;
    until("it counts", LONG, async || c.valid(&v).await).await;
    // A recovery revokes the old CA's key. While nobody has a new certificate, what Carol holds
    // of the phone is no news, and she asks at the pauses' pace.
    c.adopt(w.pp.context("bob", 2).with_revocation(ca1.name.clone()));
    secs(1).await;
    w.hub.clear();
    secs(60).await;
    assert!(c.asked().len() < 60, "{}", c.asked().len());
    // The phone has a certificate of the new one.
    b.certs.remove(&w.certs[2].name);
    b.certs.insert(ca2.certified(root, 1, FAR).await);
    b.certs.insert(w.pp.bob.certified(&ca2, 2, FAR).await);
    b.adopt(w.pp.context("bob", 2).with_revocation(ca1.name.clone()));
    b.notices.renewed().await.unwrap();
    let next = b.put(&pv, "a", b"b").await;
    until("old and new writes", LONG * 3, async || {
        c.valid(&v).await && c.valid(&next).await
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn nf10_a_removed_writer_s_ended_certificate_is_kept_and_no_longer_searched_for() {
    let w = World::new().await;
    let (o, p, pv) = group(&w, &[&w.pp.mallory]).await;
    let m = w.device(&w.pp.mallory).await;
    follows(&m, &p, &pv).await;
    let v = m.put(&pv, "a", b"a").await;
    until("the laptop has it", LONG, async || o.valid(&v).await).await;
    let root = w.pp.root("mallory");
    let ended = w.pp.mallory.certified(root, 1, 5_000).await;
    o.objects
        .store()
        .insert(ended.data_wire().unwrap())
        .unwrap();
    let bound = ndn_policy::CutBound {
        held_before_ms: None,
        upto: vec![(
            ndn_signer::StreamKey {
                key_digest: m.key.digest(),
                pid: p.pid.clone(),
                lane: 0,
            },
            u64::MAX >> 1,
        )],
    };
    let who = m.key.person();
    let cut = o.policy.removal_cut(&p, &who, bound).await.unwrap();
    let removes = vec![Removal {
        person: who.clone(),
        rid: [1; 16],
        cuts: cut.cuts,
    }];
    let r = PolicyBody {
        removes,
        ..body(&[])
    };
    o.change(&p, r).await;
    until("the laptop names it", LONG, async || {
        let log = o.log(&o.device(), &p);
        log.iter()
            .flat_map(|x| &x.names)
            .any(|x| x.has_prefix(v.name()))
    })
    .await;
    // Her devices are gone; Dave's device joins without her certificate.
    w.hub.online(&m.device(), false);
    let opts = Opts {
        without: vec![w.pp.mallory.name.clone()],
        ..Opts::default()
    };
    let c = w.device_with(&w.pp.bob, opts).await;
    lists_roles(&w, &c, "mallory", 2);
    follows(&c, &p, &pv).await;
    until("her version counts", LONG * 3, async || c.valid(&v).await).await;
    let kept = c.objects.store().held(&w.pp.mallory.name);
    assert_eq!(kept.len(), 1);
    assert_eq!(
        digest(&c.objects.store().fetch(&kept[0]).unwrap().unwrap()),
        digest(&ended.data_wire().unwrap())
    );
    secs(60).await;
    w.hub.clear();
    secs(900).await;
    assert_eq!(c.asked_for(&w.pp.mallory.name), 0);
    let _ = Instant::now();
}

/// By a clock that runs while it works, too, what ends the pauses is over with one turn: it doesn't
/// begin turn after turn while nothing happens.
#[tokio::test]
async fn what_ends_the_pauses_is_done_with_in_one_turn() {
    let w = World::new().await;
    let o = w.device(&w.pp.laptop).await;
    let (p, _) = o.create("photos", &[&w.pp.bob]).await;
    o.notices.announced(&p).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let waits = (o.notices.inner.st.lock().groups.values()).any(|g| g.ease);
    assert!(!waits, "the pauses still wait to be ended");
}

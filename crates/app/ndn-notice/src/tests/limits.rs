//! nb1–nb3 and nb5 (SHAPES-DATA-CORE §13.5): what one member or a stranger can cost the others.

use std::time::Duration;

use ndn_object::VersionName;
use ndn_packet::{Name, NameComponent};
use ndn_policy::PolicyId;

use super::world::*;
use crate::wire::{Notice, SEQ_MAX, gid_of};

const LONG: Duration = Duration::from_secs(120);
const FAR: u64 = u64::MAX / 1_000_000;

async fn followed(w: &World, writers: &[&Key]) -> (Dev, PolicyId, VersionName, Dev) {
    let o = w.device(&w.pp.laptop).await;
    let (p, pv) = o.create("photos", writers).await;
    o.notices.announced(&p).await.unwrap();
    let c = w.device(&w.pp.carol).await;
    c.notices.join(&p).await.unwrap();
    until("the policy", LONG, async || c.has(pv.name())).await;
    (o, p, pv, c)
}

/// `n`, signed by `key`, is brought to `c`. By hand: the sync driver lets a claim rise 65,536 at
/// a time, so the group would take long to ask for the highest number.
async fn take(c: &Dev, p: &PolicyId, n: &Notice, key: &Key) {
    let took = c
        .notices
        .inner
        .accept(p, &n.device, &key.notice(n), &None)
        .await;
    assert!(took.is_ok());
    assert_eq!(c.log(&n.device, p).last().unwrap().seq, n.seq);
}

#[tokio::test(start_paused = true)]
async fn nb1_a_member_s_absent_versions_take_half_the_asks_at_most() {
    let w = World::new().await;
    let (o, p, pv, c) = followed(&w, &[&w.pp.bob, &w.pp.mallory]).await;
    let b = w.device(&w.pp.bob).await;
    b.notices.join(&p).await.unwrap();
    until("the policy", LONG, async || b.has(pv.name())).await;
    let names = if cfg!(debug_assertions) {
        6_400
    } else {
        100_000
    };
    let mut h = Hand::new(&w.hub, &w.pp.mallory, &p);
    let all = absent(&w.pp.mallory, 0..names);
    for of in all.chunks(64) {
        h.write(of.to_vec());
    }
    h.tell();
    // Hers alone never take more than 32 places, however many she names.
    until("her notices are in", LONG * 60, async || {
        c.log(&w.pp.mallory.device(), &p).len() == all.len().div_ceil(64)
    })
    .await;
    w.hub.clear();
    secs(60).await;
    assert!(w.hub.most_at_once() <= 32, "{}", w.hub.most_at_once());
    for i in 0..10u8 {
        let v = b.put(&pv, "b", &[i]).await;
        let most = Duration::from_secs(20);
        until("Bob's as they come", most, async || c.has(v.name())).await;
    }
    // One device of the owner's signs the highest number there is; another one's change is had.
    let phone = w.device(&w.pp.phone).await;
    phone.notices.join(&p).await.unwrap();
    until("the policy", LONG, async || phone.has(pv.name())).await;
    let me = o.device();
    let last = Notice {
        device: me.clone(),
        gid: gid_of(&p),
        seq: SEQ_MAX,
        prev: Some([3; 32]),
        names: vec![c.full(&pv)],
    };
    w.hub.online(&me, false);
    take(&c, &p, &last, &o.key).await;
    let v2 = phone.change(&p, body(&[&w.pp.bob, &w.pp.mallory])).await;
    until("the change", LONG, async || c.has(v2.name())).await;
}

fn invented(i: u32) -> Name {
    let who = ["/bob", "/nobody"][i as usize % 2];
    n(&format!("{who}/member/x{i}"))
}

#[tokio::test(start_paused = true)]
async fn nb2_invented_names_displace_nobody() {
    let w = World::new().await;
    let (_o, p, pv, c) = followed(&w, &[&w.pp.bob]).await;
    let b = w.device(&w.pp.bob).await;
    b.notices.join(&p).await.unwrap();
    until("the policy", LONG, async || b.has(pv.name())).await;
    b.put(&pv, "a", b"0").await;
    let me = b.device();
    until("Bob is heard", LONG, async || !c.log(&me, &p).is_empty()).await;
    w.hub.clear();
    for from in (0..10_000).step_by(50) {
        let some: Vec<(Name, u64)> = (from..from + 50).map(|i| (invented(i), 3)).collect();
        w.hub.shout(&p, &some);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let kept = |c: &Dev| {
        let st = c.notices.inner.st.lock();
        st.groups[&p].claims.len()
    };
    assert!(kept(&c) <= 65, "{}", kept(&c));
    secs(60).await;
    // Four looks at once and one at a device known, each at most six asks; none for a name of
    // nobody's.
    assert!(w.hub.most_at_once() <= 30, "{}", w.hub.most_at_once());
    let mine = [n("/o"), n("/bob")];
    for a in c.asked() {
        assert!(mine.iter().any(|x| a.name.has_prefix(x)), "{}", a.name);
    }
    // Four looks of six asks each every 5.75 s, 13 times in 70 s, whoever's turn it is.
    assert!(c.asked().len() <= 13 * 4 * 6, "{}", c.asked().len());
    // Bob is heard as ever.
    let v = b.put(&pv, "a", b"1").await;
    let most = Duration::from_secs(20);
    until("Bob's next", most, async || c.has(v.name())).await;
    assert!(w.hub.longest_vector() <= 8_800);
    // A name over 100 octets is ignored.
    w.hub.clear();
    let long = n("/bob/member").append(vec![b'x'; 90]);
    assert!(long.encode_to_tlv().len() > 100);
    w.hub.shout(&p, &[(long.clone(), 1)]);
    secs(30).await;
    assert_eq!(c.asked_for(&long), 0);
}

/// Invented names, each of them news, send no member more of the asks than the others.
#[tokio::test(start_paused = true)]
async fn nb2_invented_names_load_no_member_alone() {
    let w = World::new().await;
    let (o, p, pv, c) = followed(&w, &[&w.pp.bob]).await;
    let phone = w.device(&w.pp.phone).await;
    phone.notices.join(&p).await.unwrap();
    until("the policy", LONG, async || phone.has(pv.name())).await;
    phone.put(&pv, "a", b"0").await;
    until("both are heard", LONG, async || {
        let of = c.notices.devices(&p);
        of.contains(&o.device()) && of.contains(&phone.device())
    })
    .await;
    secs(10).await;
    w.hub.clear();
    // One at a time, each looked at for the first time only.
    for i in 0..30 {
        w.hub
            .shout(&p, &[(n("/bob/member").append(format!("x{i}")), 3)]);
        secs(3).await;
    }
    let asked = c.asked();
    let of = |d: &Dev| {
        let first = (0..30).filter(|i| {
            let at = n("/bob/member").append(format!("x{i}"));
            let mut held = (asked.iter()).filter(|a| a.name.has_prefix(&at) && a.of.is_some());
            held.next().is_some_and(|a| a.of == Some(d.device()))
        });
        first.count()
    };
    let (laptop, phone) = (of(&o), of(&phone));
    assert!(laptop + phone >= 20, "{laptop} and {phone}");
    assert!(laptop > 0 && phone > 0, "{laptop} and {phone}");
}

#[tokio::test(start_paused = true)]
async fn nb2_one_member_s_many_devices_leave_the_others_their_places() {
    let w = World::new().await;
    let (_o, p, pv, c) = followed(&w, &[&w.pp.bob, &w.pp.mallory]).await;
    let root = w.pp.root("mallory");
    for i in 0..64u8 {
        let long = format!("/mallory/member/{}{i:02}/KEY/1", "m".repeat(60));
        let k = Key::new(&long, 100 + i);
        c.certs.insert(k.certified(root, 1, FAR).await);
        let mut h = Hand::new(&w.hub, &k, &p);
        h.say(absent(&k, u32::from(i) * 100..u32::from(i) * 100 + 64));
        secs(1).await;
    }
    let heard = || {
        let of = c.notices.devices(&p);
        of.iter().filter(|d| d.has_prefix(&n("/mallory"))).count()
    };
    assert!(heard() > 30, "{}", heard());
    let vouched = || {
        let st = c.notices.inner.st.lock();
        st.groups[&p].vouched.lock().clone()
    };
    let hers = vouched()
        .iter()
        .filter(|d| d.has_prefix(&n("/mallory")))
        .count();
    assert_eq!(hers, 8);
    // The owner's new phone and Bob are heard, and get their share of asks.
    let (phone, b) = (w.device(&w.pp.phone).await, w.device(&w.pp.bob).await);
    for d in [&phone, &b] {
        d.notices.join(&p).await.unwrap();
        until("the policy", LONG, async || d.has(pv.name())).await;
        let v = d.put(&pv, "a", b"a").await;
        until("heard", LONG, async || c.has(v.name())).await;
    }
    assert!(
        w.hub.longest_vector() <= 8_800,
        "{}",
        w.hub.longest_vector()
    );
    assert!(vouched().contains(&phone.device()) && vouched().contains(&b.device()));
}

#[tokio::test(start_paused = true)]
async fn nb3_no_name_of_this_host_is_ever_asked_for() {
    let w = World::new().await;
    let (o, p, pv, c) = followed(&w, &[&w.pp.bob]).await;
    let host = [
        n("/localhost/nfd/rib/register"),
        n("/localhop/nfd/rib/register"),
    ];
    // As an entry, a KeyLocator and a listed Name.
    let mut h = Hand::new(&w.hub, &w.pp.bob, &p);
    let mut entries: Vec<(Name, u64)> = host.iter().map(|x| (x.clone(), 5)).collect();
    entries.push((n("/localhost/nfd"), 1));
    w.hub.shout(&p, &entries);
    for x in &host {
        let me = w.pp.bob.device();
        let listed = Notice {
            device: me.clone(),
            gid: gid_of(&p),
            seq: 1,
            prev: None,
            names: absent(&w.pp.bob, 0..1),
        };
        let by = Key {
            name: x.clone().append("KEY").append("1"),
            seed: 21,
        };
        w.hub.cache(&listed.name(), by.notice(&listed));
        w.hub.shout(&p, &[(me, 1)]);
        secs(30).await;
        let kw = |s: &'static [u8]| NameComponent::keyword(bytes::Bytes::from_static(s));
        let version = x
            .clone()
            .append_component(kw(b"obj"))
            .append([5u8; 16])
            .append_component(NameComponent::new(162, bytes::Bytes::from_static(&[1; 32])));
        c.notices.want(&p, &[version, x.clone()]);
    }
    h.say(absent(&w.pp.bob, 0..1));
    // As the policy a listed version names.
    let c5 = pv.name().components();
    let there = host[0].components().iter().take(2).chain(&c5[1..]).cloned();
    let there = VersionName::parse(Name::from_components(there)).unwrap();
    let b = w.device(&w.pp.bob).await;
    let odd = b.put(&there, "odd", b"x").await;
    let odd = publish(
        &w.hub,
        &b.objects.store().fetch(odd.name()).unwrap().unwrap(),
    );
    h.say(vec![odd.clone()]);
    until("it is brought", LONG, async || c.asked_for(&odd) > 0).await;
    // As a listed writer, whose devices are then heard.
    let mut b = body(&[&w.pp.bob]);
    b.writers.push(n("/localhost/nfd"));
    b.writers.sort();
    let v2 = o.change(&p, b).await;
    until("the change", LONG, async || c.has(v2.name())).await;
    w.hub.shout(&p, &entries);
    let v = o.put(&pv, "a", b"a").await;
    until("asked as ever", LONG, async || c.has(v.name())).await;
    secs(60).await;
    for a in c.asked().into_iter().chain(o.asked()) {
        assert!(!a.name.is_host_scoped(), "{}", a.name);
        assert!(a.of.is_none_or(|h| !h.is_host_scoped()));
    }
}

#[tokio::test(start_paused = true)]
async fn nb5_the_highest_number_costs_a_window_of_asks() {
    let w = World::new().await;
    let (o, p, pv, c) = followed(&w, &[&w.pp.bob]).await;
    let me = w.pp.bob.device();
    let last = Notice {
        device: me.clone(),
        gid: gid_of(&p),
        seq: SEQ_MAX,
        prev: Some([3; 32]),
        names: absent(&w.pp.bob, 0..1),
    };
    take(&c, &p, &last, &w.pp.bob).await;
    w.hub.clear();
    let v = o.put(&pv, "a", b"a").await;
    let most = Duration::from_secs(20);
    until("another's is not delayed", most, async || c.has(v.name())).await;
    secs(600).await;
    let numbers: std::collections::BTreeSet<Name> = (c.asked().into_iter())
        .filter(|a| a.name.has_prefix(&me))
        .map(|a| a.name)
        .collect();
    assert!(numbers.len() <= 65 + 1, "{}", numbers.len());
    let owed = c.notices.status(&p).owed;
    assert!(owed <= 66, "{owed}");
}

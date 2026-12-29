//! np1–np7 (SHAPES-DATA-CORE §13.5): what a device announces, when, and what outlives its
//! notices.

use std::time::Duration;

use bytes::Bytes;
use ndn_object::VersionName;
use ndn_packet::encode::InterestBuilder;
use ndn_packet::{Data, Interest, Name, NameComponent};
use ndn_policy::{PolicyBody, PolicyId, Removal};
use ndn_refusal::NextStep;

use super::assert_reason;
use super::world::*;
use crate::wire::Notice;
use crate::{Changed, NoticeAlert};

const LONG: Duration = Duration::from_secs(120);

/// What the notices of `d` in its own store name, in order, bare.
fn named(d: &Dev, p: &PolicyId) -> Vec<Name> {
    named_by(d, &d.device(), p)
}

fn named_by(d: &Dev, of: &Name, p: &PolicyId) -> Vec<Name> {
    (d.log(of, p).into_iter())
        .flat_map(|x| x.names)
        .map(|n| {
            let c = n.components();
            Name::from_components(c[..c.len() - 1].iter().cloned())
        })
        .collect()
}

fn names(vs: &[VersionName]) -> Vec<Name> {
    vs.iter().map(|v| v.name().clone()).collect()
}

/// The numbers of the notices held of `of`, without a hole from 1 on.
fn numbered(d: &Dev, of: &Name, p: &PolicyId) -> u64 {
    let seqs: Vec<u64> = d.log(of, p).iter().map(|x| x.seq).collect();
    assert!(seqs.iter().copied().eq(1..=seqs.len() as u64), "{seqs:?}");
    seqs.len() as u64
}

fn removal(person: &Key) -> Removal {
    Removal {
        person: person.person(),
        rid: [7; 16],
        cuts: Vec::new(),
    }
}

fn without(b: PolicyBody, who: &Key) -> PolicyBody {
    let mut b = b;
    b.writers.retain(|w| *w != who.person());
    b.removes = vec![removal(who)];
    b
}

/// The highest number this device's vectors named itself with.
fn told(d: &Dev) -> u64 {
    let me = d.device();
    (d.hub.vectors(&me).into_iter().flatten())
        .filter(|e| e.name == me)
        .map(|e| e.seq)
        .max()
        .unwrap_or(0)
}

#[tokio::test(start_paused = true)]
async fn np1_every_version_in_order_and_no_number_skipped() {
    let w = World::new().await;
    let o = w.device(&w.pp.laptop).await;
    let (p, pv) = o.create("photos", &[&w.pp.bob]).await;
    let mut vs = vec![pv.clone()];
    for i in 0..100u32 {
        vs.push(o.put(&pv, &format!("d{i}"), &i.to_be_bytes()).await);
    }
    o.notices.announced(&p).await.unwrap();
    assert_eq!(named(&o, &p), names(&vs), "in admission order, each once");
    let n = numbered(&o, &o.device(), &p);
    assert!(n < 101, "a burst shares notices: {n}");
    until("the group hears it", LONG, async || told(&o) == n).await;

    // A sync that fails announces nothing and says why; that a later one ends well proves
    // nothing, so nothing is announced until the store is opened again.
    o.disks[0].fail_sync(true);
    let v = o.objects.store().insert(
        // Written past the ledger, whose own sync would refuse the put.
        other_store_version(&w, &pv).await,
    );
    v.unwrap();
    assert_reason(o.notices.announced(&p).await, NextStep::FixLocal, 96);
    secs(30).await;
    assert_eq!(told(&o), n);
    o.disks[0].fail_sync(false);
    secs(200).await;
    assert_eq!(told(&o), n);
    assert_reason(o.notices.announced(&p).await, NextStep::FixLocal, 96);
    // Closing says so too, and the store can be opened again after it.
    assert_reason(o.notices.close().await, NextStep::FixLocal, 1);
    let o = o.restart(None, false).await;
    o.notices.join(&p).await.unwrap();
    o.notices.announced(&p).await.unwrap();
    until("announced", LONG, async || told(&o) == n + 1).await;
}

/// A version of the laptop's own key, made on another store.
async fn other_store_version(w: &World, pv: &VersionName) -> bytes::Bytes {
    let hub = Hub::new();
    let there = World {
        hub,
        pp: people(),
        certs: w.certs.clone(),
    };
    let d = there.device(&there.pp.laptop).await;
    let v = d.put(pv, "late", b"late").await;
    d.objects.store().fetch(v.name()).unwrap().unwrap()
}

#[tokio::test(start_paused = true)]
async fn np1_a_kill_at_every_write_loses_no_version() {
    for while_it_puts in [false, true] {
        killed_at_every_write(while_it_puts).await;
    }
}

/// The kills come while versions are put, or once they are and wait to be announced.
async fn killed_at_every_write(while_it_puts: bool) {
    let w = World::new().await;
    let mut step = 0;
    loop {
        let o = w.device(&w.pp.laptop).await;
        let (p, pv) = o.create("photos", &[]).await;
        o.notices.announced(&p).await.unwrap();
        let mut vs = vec![pv.clone()];
        // The process dies after `step` more writes, to whichever disk.
        if while_it_puts {
            o.die_after(step);
        }
        for i in 0..3u8 {
            vs.push(o.put(&pv, &format!("d{i}"), &[i]).await);
        }
        if !while_it_puts {
            o.die_after(step);
        }
        secs(2).await;
        let died = o.died();
        let o = o.restart(None, false).await;
        // What it holds: a put the kill came before was never made.
        vs.retain(|v| o.has(v.name()));
        assert!(while_it_puts || vs.len() == 4);
        o.notices.join(&p).await.unwrap();
        vs.push(o.put(&pv, "after", b"x").await);
        o.notices.announced(&p).await.unwrap();
        let mut got = named(&o, &p);
        got.sort();
        let mut all = names(&vs);
        all.sort();
        assert_eq!(got, all, "each once; killed after {step}");
        numbered(&o, &o.device(), &p);
        if !died {
            break;
        }
        step += 1;
    }
    assert!(step > 3, "it was killed at {step} places");
}

#[tokio::test(start_paused = true)]
async fn np2_nothing_announced_is_lost_with_the_power() {
    let w = World::new().await;
    for lost in 0..12 {
        let o = w.device(&w.pp.laptop).await;
        let (p, pv) = o.create("photos", &[]).await;
        let c = w.device(&w.pp.carol).await;
        c.notices.join(&p).await.unwrap();
        for i in 0..4u8 {
            o.put(&pv, &format!("d{i}"), &[i]).await;
            tokio::time::sleep(Duration::from_millis(lost * 7)).await;
        }
        let me = o.device();
        let seen = told(&o);
        let given = numbered(&c, &me, &p);
        o.disks[0].cut_power();
        let o = o.restart(None, false).await;
        assert!(seen.max(given) <= numbered(&o, &me, &p), "{seen} {given}");
        for v in named(&o, &p) {
            assert!(o.has(&v), "{v} was announced");
        }
        // A power cut also takes what the notices' own records ran ahead of.
        o.notices.join(&p).await.unwrap();
        o.notices.announced(&p).await.unwrap();
        for n in named_by(&c, &me, &p) {
            assert!(o.has(&n) && named(&o, &p).contains(&n));
        }
        drop((o, c));
        secs(1).await;
        w.hub.clear();
    }
}

#[tokio::test(start_paused = true)]
async fn np3_a_hold_announces_nothing_also_after_a_restart() {
    let w = World::new().await;
    let o = w.device_with(
        &w.pp.laptop,
        Opts {
            hold: true,
            ..Opts::default()
        },
    );
    let o = o.await;
    let (p, pv) = o.create("photos", &[]).await;
    let mut vs = vec![pv.clone(), o.put(&pv, "a", b"a").await];
    secs(60).await;
    assert!(o.log(&o.device(), &p).is_empty() && told(&o) == 0);
    let waits = tokio::time::timeout(Duration::from_secs(60), o.notices.announced(&p));
    assert!(waits.await.is_err(), "it waits for the hold too");
    let o = o.restart(None, true).await;
    o.notices.join(&p).await.unwrap();
    secs(60).await;
    assert!(o.log(&o.device(), &p).is_empty());
    vs.push(o.put(&pv, "b", b"b").await);
    o.notices.hold(false);
    o.notices.announced(&p).await.unwrap();
    assert_eq!(named(&o, &p), names(&vs), "all of it once it returns");
    // A capability is never named.
    assert!(vs.iter().all(|v| v.keyword() != b"cap"));
}

#[tokio::test(start_paused = true)]
async fn np4_a_revoked_phone_s_versions_are_named_by_the_same_person_s_laptop() {
    let w = World::new().await;
    let o = w.device(&w.pp.laptop).await;
    let (p, pv) = o.create("photos", &[&w.pp.bob]).await;
    let (phone, laptop) = (w.device(&w.pp.bob).await, w.device(&w.pp.bob2).await);
    for d in [&phone, &laptop] {
        d.notices.join(&p).await.unwrap();
        until("the policy", LONG, async || d.has(pv.name())).await;
    }
    phone.notices.announced(&p).await.unwrap();
    let vs = [
        phone.put(&pv, "a", b"a").await,
        phone.put(&pv, "b", b"b").await,
    ];
    until("Bob's laptop has them", LONG, async || {
        vs.iter().all(|v| laptop.has(v.name()))
    })
    .await;
    // The root is offline; Bob revokes his phone, keeping the first by its full name.
    w.hub.online(&o.device(), false);
    let kept = laptop.full(&vs[0]);
    laptop.adopt(w.pp.revoking("bob", 2, &w.pp.bob, &[kept]));
    until("named again", LONG, async || {
        named(&laptop, &p).contains(vs[0].name())
    })
    .await;
    secs(120).await;
    assert_eq!(
        named(&laptop, &p),
        names(&vs[..1]),
        "what still counts, once"
    );
    // Again at open: nothing.
    let laptop = laptop.restart(None, false).await;
    laptop.notices.join(&p).await.unwrap();
    secs(120).await;
    assert_eq!(named(&laptop, &p), names(&vs[..1]));
}

/// The cut keeps what the removing device held. When the root never had it and the writer is
/// gone, nobody else can tell of it.
#[tokio::test(start_paused = true)]
async fn np4_what_a_cut_keeps_is_named_by_whoever_made_it() {
    let w = World::new().await;
    let o = w.device(&w.pp.laptop).await;
    let (p, pv) = o.create("photos", &[&w.pp.bob, &w.pp.mallory]).await;
    let (phone, bob) = (w.device(&w.pp.phone).await, w.device(&w.pp.bob).await);
    let m = w.device(&w.pp.mallory).await;
    for d in [&phone, &bob, &m] {
        d.notices.join(&p).await.unwrap();
        until("the policy", LONG, async || d.has(pv.name())).await;
    }
    w.hub.online(&o.device(), false);
    let v = m.put(&pv, "m", b"m").await;
    for d in [&phone, &bob] {
        until("they have it", LONG, async || d.valid(&v).await).await;
    }
    w.hub.online(&m.device(), false);
    let mallory = m.key.person();
    let stream = ndn_signer::StreamKey {
        key_digest: m.key.digest(),
        pid: p.pid.clone(),
        lane: 0,
    };
    let bound = ndn_policy::CutBound {
        held_before_ms: None,
        upto: vec![(stream, 9)],
    };
    phone.fresh(&p);
    phone.policy.refresh().await.unwrap();
    let cut = phone.policy.removal_cut(&p, &mallory, bound).await.unwrap();
    let mut b = without(body(&[&w.pp.bob]), &m.key);
    b.removes[0].cuts = cut.cuts;
    let r = phone.change(&p, b).await;
    until("the removal", LONG, async || bob.has(r.name())).await;
    secs(60).await;
    w.hub.online(&o.device(), true);
    until("the root has it", LONG, async || o.valid(&v).await).await;
    secs(120).await;
    let of_hers = |d: &Dev| {
        let mine = named(d, &p);
        mine.iter().filter(|n| n.has_prefix(&mallory)).count()
    };
    assert_eq!(of_hers(&phone) + of_hers(&o), 1, "once is enough");
    assert_eq!(of_hers(&bob), 0);
}

/// A cut may keep another copy than the first one held: each is named again.
#[tokio::test(start_paused = true)]
async fn np4_every_copy_is_named_again() {
    let w = World::new().await;
    let o = w.device(&w.pp.laptop).await;
    let (p, pv) = o.create("photos", &[&w.pp.bob, &w.pp.mallory]).await;
    let opts = Opts {
        hold: true,
        ..Opts::default()
    };
    let m = w.device_with(&w.pp.mallory, opts).await;
    m.notices.join(&p).await.unwrap();
    until("the policy", LONG, async || m.has(pv.name())).await;
    let v = m.put(&pv, "m", b"m").await;
    let wire = m.objects.store().fetch(v.name()).unwrap().unwrap();
    let content = Data::decode(wire.clone())
        .unwrap()
        .content()
        .unwrap()
        .clone();
    let other = w.pp.mallory.fresh_data(v.name().clone(), &content);
    assert_ne!(other, wire);
    for x in [other, wire] {
        o.policy.admit(x).await.unwrap();
    }
    let mallory = m.key.person();
    let stream = ndn_signer::StreamKey {
        key_digest: m.key.digest(),
        pid: p.pid.clone(),
        lane: 0,
    };
    let bound = ndn_policy::CutBound {
        held_before_ms: None,
        upto: vec![(stream, 9)],
    };
    o.policy.refresh().await.unwrap();
    let cut = o.policy.removal_cut(&p, &mallory, bound).await.unwrap();
    let mut b = without(body(&[&w.pp.bob]), &m.key);
    b.removes[0].cuts = cut.cuts;
    o.change(&p, b).await;
    let of_hers = || -> Vec<Name> {
        (o.log(&o.device(), &p).into_iter().flat_map(|x| x.names))
            .filter(|x| x.has_prefix(&mallory))
            .collect()
    };
    until("both named", LONG, async || of_hers().len() == 2).await;
    assert!(of_hers().contains(&m.full(&v)));
}

/// A foreign Name too long for any notice holds back nothing.
#[tokio::test(start_paused = true)]
async fn np4_a_name_that_fits_no_notice_holds_back_nothing() {
    let w = World::new().await;
    let o = w.device(&w.pp.laptop).await;
    let (p, pv) = o.create("photos", &[&w.pp.bob]).await;
    o.notices.announced(&p).await.unwrap();
    let long = n("/a").append([0u8; crate::wire::NOTICE_MAX]);
    let short = absent(&w.pp.bob, 0..1)[0].clone();
    {
        let mut st = o.notices.inner.st.lock();
        let g = st.groups.get_mut(&p).unwrap();
        g.publish.name_too(&[long, short.clone()]);
    }
    let v = o.put(&pv, "a", b"a").await;
    o.notices.announced(&p).await.unwrap();
    until("both", LONG, async || {
        let of: Vec<Name> = (o.log(&o.device(), &p).into_iter())
            .flat_map(|x| x.names)
            .collect();
        of.contains(&short) && of.contains(&o.full(&v))
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn np4_a_removed_writer_s_versions_are_named_by_the_root_alone() {
    let w = World::new().await;
    let o = w.device(&w.pp.laptop).await;
    let (p, pv) = o.create("photos", &[&w.pp.bob, &w.pp.mallory]).await;
    let (phone, bob) = (w.device(&w.pp.phone).await, w.device(&w.pp.bob).await);
    let m = w.device(&w.pp.mallory).await;
    for d in [&phone, &bob, &m] {
        d.notices.join(&p).await.unwrap();
        until("the policy", LONG, async || d.has(pv.name())).await;
    }
    let mut vs = Vec::new();
    for i in 0..3u8 {
        vs.push(m.put(&pv, &format!("m{i}"), &[i]).await);
        m.notices.announced(&p).await.unwrap();
        secs(1).await;
    }
    for d in [&o, &phone, &bob] {
        until("everyone has them", LONG, async || {
            vs.iter().all(|v| d.has(v.name()))
        })
        .await;
    }
    // One of her notices is missing at the root, and one version none names.
    let me = m.device();
    let gone = o.log(&me, &p)[1].clone();
    let full = o.objects.store().held(&gone.name())[0].clone();
    let forget = ndn_object::Forget::Whole;
    o.objects.store().forget(&full, forget).unwrap();
    let o = o.restart(None, false).await;
    o.notices.join(&p).await.unwrap();
    w.hub.online(&me, false);
    let unnamed = m.put(&pv, "quiet", b"quiet").await;
    let wire = m.objects.store().fetch(unnamed.name()).unwrap().unwrap();
    o.policy.admit(wire).await.unwrap();
    vs.push(unnamed);
    let mallory = m.key.person();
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
    o.policy.refresh().await.unwrap();
    let cut = o.policy.removal_cut(&p, &mallory, bound).await.unwrap();
    let mut b = without(body(&[&w.pp.bob]), &m.key);
    b.removes[0].cuts = cut.cuts;
    let r = o.change(&p, b).await;
    until("the root names all of hers", LONG, async || {
        let by = named(&o, &p);
        vs.iter().all(|v| by.contains(v.name()))
    })
    .await;
    for d in [&phone, &bob] {
        until("the removal", LONG, async || d.has(r.name())).await;
    }
    secs(120).await;
    let of_hers = |d: &Dev| {
        let mine = named(d, &p);
        mine.iter().filter(|n| n.has_prefix(&mallory)).count()
    };
    assert_eq!((of_hers(&phone), of_hers(&bob)), (0, 0));
    assert_eq!(of_hers(&o), vs.len(), "each once");
    assert_eq!(o.notices.status(&p).owed, 0, "what nobody asks for");
    let o = o.restart(None, false).await;
    o.notices.join(&p).await.unwrap();
    secs(120).await;
    assert_eq!(of_hers(&o), vs.len(), "nothing new at open");
}

#[tokio::test(start_paused = true)]
async fn np4_a_version_that_counts_late_is_named_late() {
    let w = World::new().await;
    let o = w.device(&w.pp.laptop).await;
    let (p, pv) = o.create("photos", &[&w.pp.mallory]).await;
    let m = w.device(&w.pp.mallory).await;
    m.notices.join(&p).await.unwrap();
    until("the policy", LONG, async || m.has(pv.name())).await;
    // Removed with a cut whose tip the root doesn't hold: her first version waits for it.
    w.hub.online(&m.device(), false);
    let first = m.put(&pv, "a", b"1").await;
    let tip = m.put(&pv, "a", b"2").await;
    let wire = |v: &VersionName| m.objects.store().fetch(v.name()).unwrap().unwrap();
    let signed = ndn_security::signed_region_digest(&ndn_packet::Data::decode(wire(&tip)).unwrap());
    let env = |v: &VersionName| ndn_object::envelope(&wire(v)).unwrap();
    let mut b = without(body(&[]), &m.key);
    b.removes[0].cuts = vec![ndn_policy::Cut {
        stream: ndn_signer::StreamKey {
            key_digest: m.key.digest(),
            pid: p.pid.clone(),
            lane: env(&tip).lane,
        },
        runs: vec![(1, env(&tip).seq)],
        tips: vec![ndn_policy::Tip {
            wseq: env(&tip).seq,
            name: tip.name().clone(),
            signed_digest: signed,
        }],
    }];
    o.change(&p, b).await;
    o.policy.admit(wire(&first)).await.unwrap();
    secs(60).await;
    assert!(
        !named(&o, &p).contains(first.name()),
        "it does not count yet"
    );
    o.policy.admit(wire(&tip)).await.unwrap();
    until("named", LONG, async || {
        let by = named(&o, &p);
        by.contains(first.name()) && by.contains(tip.name())
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn np5_a_restored_store_gets_its_own_notices_back() {
    let w = World::new().await;
    let o = w.device(&w.pp.laptop).await;
    let (p, pv) = o.create("photos", &[&w.pp.bob]).await;
    let b = w.device(&w.pp.bob).await;
    let c = w.device(&w.pp.phone).await;
    for d in [&b, &c] {
        d.notices.join(&p).await.unwrap();
        until("the policy", LONG, async || d.has(pv.name())).await;
    }
    c.put(&pv, "c", b"c").await;
    let v1 = b.put(&pv, "a", b"1").await;
    b.notices.announced(&p).await.unwrap();
    let old = b.disks.each_ref().map(|d| d.image());
    let mut vs = vec![v1];
    for i in 2..6u8 {
        vs.push(b.put(&pv, "a", &[i]).await);
        b.notices.announced(&p).await.unwrap();
    }
    let me = b.device();
    let top = numbered(&b, &me, &p);
    assert_eq!(top, 5);
    until("the phone has it all", LONG, async || {
        numbered_loosely(&c, &me, &p) == 5 && vs.iter().all(|v| c.has(v.name()))
    })
    .await;
    // One in the middle is nowhere at first.
    let at = c.objects.store().held(&c.log(&me, &p)[2].name())[0].clone();
    let missing = c.objects.store().fetch(&at).unwrap().unwrap();
    c.disks[0].put(c.log(&me, &p)[2].name(), missing.clone());
    w.hub.lose(&c.log(&me, &p)[2].name());
    let b = b.restart(Some(old), false).await;
    assert_eq!(b.log(&me, &p).len(), 1);
    b.notices.join(&p).await.unwrap();
    w.hub.online(&w.pp.laptop.device(), true);
    until("all of them, down the chain", LONG, async || {
        b.log(&me, &p).len() == 5
    })
    .await;
    // Nobody is asked for them by this device's own name.
    let own: Vec<Asked> = (w.hub.asks(&me).into_iter())
        .filter(|a| a.name.has_prefix(&me) && a.of.is_none())
        .collect();
    assert!(own.is_empty(), "{own:?}");
    until("its own versions", LONG, async || {
        vs.iter().all(|v| b.has(v.name()))
    })
    .await;
    let next = b.put(&pv, "a", b"next").await;
    b.notices.announced(&p).await.unwrap();
    let log = b.log(&me, &p);
    assert_eq!(numbered(&b, &me, &p), 6);
    assert_eq!(named(&b, &p).last(), Some(next.name()));
    assert_eq!(log[5].prev, Some(digest(&b, &me, &p, 5)));
    assert!(b.notices.take_alerts().is_empty());
    // A made-up own number moves nothing.
    w.hub.shout(&p, &[(me.clone(), 1 << 60)]);
    secs(30).await;
    b.put(&pv, "a", b"more").await;
    b.notices.announced(&p).await.unwrap();
    assert_eq!(numbered(&b, &me, &p), 7);
}

fn numbered_loosely(d: &Dev, of: &Name, p: &PolicyId) -> usize {
    d.log(of, p).len()
}

fn digest(d: &Dev, of: &Name, p: &PolicyId, seq: u64) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(d.notice(of, p, seq).unwrap()).into()
}

/// The laptop restored at `at` signs another branch; the lost one held Mallory's removal.
async fn np6_restored(longer: bool) {
    let w = World::new().await;
    let o = w.device(&w.pp.laptop).await;
    let (p, pv) = o.create("photos", &[&w.pp.bob, &w.pp.mallory]).await;
    let phone = w.device(&w.pp.phone).await;
    phone.notices.join(&p).await.unwrap();
    for i in 0..3u8 {
        o.put(&pv, &format!("d{i}"), &[i]).await;
        o.notices.announced(&p).await.unwrap();
    }
    let me = o.device();
    let old = o.disks.each_ref().map(|d| d.image());
    let base = numbered(&o, &me, &p);
    let r = o
        .change(&p, without(body(&[&w.pp.bob]), &w.pp.mallory))
        .await;
    o.notices.announced(&p).await.unwrap();
    for i in 3..6u8 {
        o.put(&pv, &format!("d{i}"), &[i]).await;
        o.notices.announced(&p).await.unwrap();
    }
    let top = numbered(&o, &me, &p);
    until("the phone has the lost branch", LONG, async || {
        phone.log(&me, &p).len() as u64 == top && phone.has(r.name())
    })
    .await;
    // Restored and used offline.
    w.hub.online(&me, false);
    let o = o.restart(Some(old), false).await;
    w.hub.online(&me, false);
    o.notices.join(&p).await.unwrap();
    for i in 0..(top - base + u64::from(longer)) {
        o.put(&pv, &format!("n{i}"), &[9]).await;
        o.notices.announced(&p).await.unwrap();
    }
    assert_eq!(numbered(&o, &me, &p), top + u64::from(longer));
    w.hub.online(&me, true);
    if !longer {
        // Nothing in the group tells of the second one at the top: a member's copy does.
        let wire = o.notice(&me, &p, top).unwrap();
        assert!(
            phone
                .notices
                .inner
                .accept_or_seek(&p, &me, wire, &None)
                .await
        );
    }
    until("the phone names the removal again", LONG * 3, async || {
        named(&phone, &p).contains(r.name())
    })
    .await;
    let forked = |a: NoticeAlert| matches!(a, NoticeAlert::Forked { device, .. } if device == me);
    assert!(phone.notices.take_alerts().into_iter().any(forked));
    // Someone who joins now refuses Mallory.
    let late = w.device(&w.pp.bob).await;
    late.notices.join(&p).await.unwrap();
    until("the removal", LONG * 3, async || {
        let m = late.policy.members(&p).await.unwrap();
        m.removed.contains(&w.pp.mallory.person())
    })
    .await;
    // Even with the laptop's own notices alone gone from the phone's view it stays named once.
    secs(300).await;
    let again = named(&phone, &p);
    assert_eq!(again.iter().filter(|n| *n == r.name()).count(), 1);
}

#[tokio::test(start_paused = true)]
async fn np6_a_branch_a_backup_cut_off_is_named_again() {
    np6_restored(true).await;
}

#[tokio::test(start_paused = true)]
async fn np6_also_when_both_branches_end_at_one_number() {
    np6_restored(false).await;
}

#[tokio::test(start_paused = true)]
async fn np7_no_ask_brings_out_a_notice_before_it_is_announced() {
    let w = World::new().await;
    let o = w.device(&w.pp.laptop).await;
    let (p, pv) = o.create("photos", &[]).await;
    o.notices.announced(&p).await.unwrap();
    let me = o.device();
    let ask = |name: Name| Interest::decode(InterestBuilder::new(name).build()).unwrap();
    let copy = |name: &Name| ask(copy_ask(&me, name));
    let first = Notice::name_of(&me, &crate::wire::gid_of(&p), 1);
    assert!(o.notices.answer(&ask(first.clone())).is_some());
    assert!(o.notices.answer(&copy(&first)).is_some());
    // A version of its own is given as a held copy once it is durable, like its notice.
    o.notices.hold(true);
    let v = o.put(&pv, "early", b"early").await;
    o.policy.refresh().await.unwrap();
    assert!(o.notices.answer(&copy(v.name())).is_none());
    o.notices.hold(false);
    o.notices.announced(&p).await.unwrap();
    assert!(o.notices.answer(&copy(v.name())).is_some());
    let at = told(&o) + 1;
    // The next one is stored, and its sync fails.
    o.disks[0].fail_sync(true);
    let wire = other_store_version(&w, &pv).await;
    o.objects.store().insert(wire).unwrap();
    assert_reason(o.notices.announced(&p).await, NextStep::FixLocal, 96);
    let next = Notice::name_of(&me, &crate::wire::gid_of(&p), at);
    assert!(o.has(&next), "stored");
    let full = o.objects.store().held(&next)[0].clone();
    for name in [&next, &full] {
        assert!(o.notices.answer(&ask(name.clone())).is_none());
        assert!(o.notices.answer(&copy(name)).is_none());
    }
    // Nor after a restart, until it is synced.
    o.disks[0].fail_sync(false);
    let o = o.restart(None, false).await;
    o.notices.join(&p).await.unwrap();
    until("announced", LONG, async || {
        o.notices.announced(&p).await.is_ok()
    })
    .await;
    assert!(o.notices.answer(&ask(next)).is_some());
    let Changed::All = o.notices.take_changed() else {
        panic!("the first call after open tells everything")
    };
}

/// The turn that a version's admission began can end before the version was judged. Whoever
/// judges it then, the change is told, with nothing else coming in.
#[tokio::test(start_paused = true)]
async fn nw4_what_counts_after_the_turn_of_its_admission_is_told_too() {
    let w = World::new().await;
    let o = w.device(&w.pp.laptop).await;
    let (p, pv) = o.create("photos", &[]).await;
    o.notices.announced(&p).await.unwrap();
    tokio::time::sleep(Duration::from_secs(5)).await;
    o.notices.take_changed();
    let v = {
        let _turn = o.notices.inner.busy.lock().await;
        let v = o.put(&pv, "a", b"a").await;
        o.policy.refresh().await.unwrap();
        let admitted = *o.objects.store().admissions().borrow();
        o.notices.inner.st.lock().admitted = admitted;
        v
    };
    until("it is told of", LONG, async || {
        let Changed::These(x) = o.notices.take_changed() else {
            panic!("everything was told before")
        };
        x.contains(&(p.clone(), v.pid()))
    })
    .await;
}

/// `rx` ticks within a minute.
async fn ticks(rx: &mut tokio::sync::watch::Receiver<u64>, what: &str) {
    let r = tokio::time::timeout(std::time::Duration::from_secs(60), rx.changed()).await;
    r.unwrap_or_else(|_| panic!("{what}: no tick")).unwrap();
}

#[tokio::test(start_paused = true)]
async fn nw3_every_change_ticks_whoever_empties_the_queue() {
    let w = World::new().await;
    let o = w.device(&w.pp.laptop).await;
    let (p, pv) = o.create("photos", &[&w.pp.bob]).await;
    o.notices.announced(&p).await.unwrap();
    let quiet = async |rx: &mut tokio::sync::watch::Receiver<u64>| {
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        rx.mark_unchanged();
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        assert!(!rx.has_changed().unwrap(), "nothing happens");
    };
    // Nobody has looked yet: everything may have changed, and each change ticks all the same.
    let mut rx = o.notices.changes();
    quiet(&mut rx).await;
    let v = o.put(&pv, "a", b"a").await;
    ticks(&mut rx, "a data version").await;
    quiet(&mut rx).await;
    // A list, a key packet, a policy version, a hold: by the policy, whoever looks.
    let lid = ndn_object::ObjectRoot([7; 16]);
    let packet = [
        NameComponent::generic(Bytes::from_static(&[1; 32])),
        NameComponent::generic(Bytes::from_static(&[2; 16])),
    ];
    for (kind, readable) in [
        (ndn_object::KIND_ACL, Vec::new()),
        (ndn_object::KIND_KEY, packet.to_vec()),
    ] {
        let draft = ndn_object::Draft {
            oid: Some(ndn_object::Oid {
                root: lid,
                readable,
            }),
            kind,
            parents: Vec::new(),
            policy: Some(pv.clone()),
            claim: o.claim(&pv.pid()).await,
            value: ndn_object::Value::Plain(Bytes::from_static(b"x")),
            path: None,
        };
        let wire = {
            let v = o.objects.put(draft).await.unwrap();
            o.objects.store().fetch(v.name()).unwrap().unwrap()
        };
        o.policy.admit(wire).await.unwrap();
        ticks(&mut rx, "a list or a packet").await;
        quiet(&mut rx).await;
    }
    o.change(&p, body(&[&w.pp.bob, &w.pp.carol])).await;
    ticks(&mut rx, "a policy version").await;
    quiet(&mut rx).await;
    let c = pv.name().components();
    let absent = Name::from_components(c[..c.len() - 1].iter().cloned())
        .append_component(NameComponent::new(162, Bytes::from_static(&[9; 32])))
        .append_implicit_digest([9; 32]);
    o.adopt(w.pp.revoking("o", 2, &w.pp.phone, &[absent]));
    ticks(&mut rx, "a hold").await;
    assert!(o.policy.on_hold(&p).await.unwrap());

    // After a tick the change is in the notices' own queue: who only waits for ticks finds it.
    let o = w.device(&w.pp.phone).await;
    let (_, pv) = o.create("notes", &[]).await;
    let mut rx = o.notices.changes();
    let v2 = o.put(&pv, "b", b"b").await;
    let mut found = false;
    while !found {
        ticks(&mut rx, "the change is queued").await;
        rx.borrow_and_update();
        found = match o.notices.take_changed() {
            Changed::All => o.valid(&v2).await && !rx.has_changed().unwrap(),
            Changed::These(x) => x.iter().any(|(_, oid)| *oid == v2.pid()),
        };
    }
    let v3 = o.put(&pv, "c", b"c").await;
    loop {
        ticks(&mut rx, "the next one is queued").await;
        rx.borrow_and_update();
        if let Changed::These(x) = o.notices.take_changed()
            && x.iter().any(|(_, oid)| *oid == v3.pid())
        {
            break;
        }
    }
    let _ = v;
}

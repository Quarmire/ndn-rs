//! js1–js6: who may link while who is in, what a link carries, and splits becoming one again.

use std::collections::BTreeSet;
use std::time::Duration;

use bytes::Bytes;
use ndn_access::{Admission, key_list_prefix, lid_of, list_prefix};
use ndn_notice::group_of;
use ndn_object::ObjectRoot;
use ndn_packet::{Name, NameComponent};
use ndn_policy::PolicyId;
use ndn_refusal::NextStep::FixRequest;
use ndn_surface::{
    Collection, Departure, Entry, LinkChange, Row, Sink, Surfaced, Table, encode, mark_of,
};

use super::assert_reason;
use super::invite::hold;
use super::people::n;
use super::world::*;
use crate::surface::collection_of;
use crate::{Code, CodeState, Offer, Role, Surface};

const DAY: u64 = 24 * HOUR;

fn kw(word: &'static str) -> NameComponent {
    NameComponent::keyword(Bytes::from_static(word.as_bytes()))
}

fn version(base: &Name) -> Name {
    base.clone()
        .append_component(NameComponent::new(162, Bytes::from_static(&[7; 32])))
}

fn digest(base: &Name) -> Name {
    base.clone()
        .append_component(NameComponent::new(2, Bytes::from_static(&[8; 32])))
}

fn object(person: &str, id: u8) -> Name {
    version(&n(person).append_component(kw("obj")).append([id; 16]))
}

fn copy(holder: &str, of: &Name) -> Name {
    n(holder)
        .append_component(kw("held"))
        .append([1; 8])
        .append(of.encode_to_tlv())
}

/// Each row's names, and beside them the nearest that are another collection's, another
/// person's or nobody's.
fn beside(row: Row, p: &PolicyId, q: &PolicyId) -> (Vec<Name>, Vec<Name>) {
    let (lid, other) = (lid_of(p), lid_of(q));
    let acl = |l: &ObjectRoot| list_prefix(&n("/alice"), l);
    let of_ntc = |g: &Name| {
        n("/x/y")
            .append_component(kw("ntc"))
            .append_component(g.components().last().unwrap().clone())
            .append("s")
            .append_segment(3)
    };
    let chan = |g: Name| digest(&g.append_component(kw("chan")));
    let proof = |v: &Name| {
        let mut x = n("/bob/member/phone").append_component(kw("held"));
        for c in v.components() {
            x = x.append_component(c.clone());
        }
        digest(&x.append([3; 16]))
    };
    let known = object("/bob", 1);
    match row {
        Row::Policy => {
            let deeper = p.prefix().append("more");
            let piece = p.prefix().append_component(kw("piece")).append([1; 32]);
            (
                vec![version(&p.prefix()), piece.append_segment(0)],
                vec![version(&q.prefix()), version(&deeper), p.prefix()],
            )
        }
        Row::List => (
            vec![version(&acl(&lid))],
            vec![version(&acl(&other)), acl(&lid)],
        ),
        Row::KeyPacket => {
            let key = |l: &ObjectRoot| key_list_prefix(&n("/alice"), l);
            let at = |l: &ObjectRoot| key(l).append([1; 32]).append([2; 16]);
            (
                vec![at(&lid), version(&at(&lid))],
                vec![version(&at(&other)), key(&lid)],
            )
        }
        Row::Value => (
            vec![known.clone(), object("/dave", 1), object("/alice", 1)],
            vec![
                object("/bob", 2),
                object("/carol", 1),
                object("/erin", 1),
                n("/bob").append_component(kw("obj")),
            ],
        ),
        Row::Notice => (vec![of_ntc(&group_of(p))], vec![of_ntc(&group_of(q))]),
        Row::HeldCopy => (
            vec![
                copy("/x/y", &known),
                copy("/x/y", &version(&p.prefix())),
                copy("/x/y", &n("/carol/KEY/1/self/v=1")),
            ],
            vec![
                copy("/x/y", &copy("/x/y", &known)),
                copy("/x/y", &object("/bob", 2)),
                copy("/x/y", &version(&q.prefix())),
                copy("/x/y", &n("/erin/KEY/1/self/v=1")),
                copy("/x/y", &proof(&known)),
            ],
        ),
        Row::HoldProof => (
            vec![proof(&known)],
            vec![proof(&object("/bob", 2)), proof(&version(&q.prefix()))],
        ),
        Row::Sync => (
            vec![group_of(p).append_version(2).append("x")],
            vec![
                group_of(q).append_version(2).append("x"),
                group_of(p).append_version(3).append("x"),
                n("/bob/32=sync/x"),
            ],
        ),
        Row::Announce => (
            vec![chan(group_of(p))],
            vec![
                chan(group_of(q)),
                group_of(p).append_component(kw("chan")),
                chan(group_of(p)).append("more"),
            ],
        ),
        Row::Channel => (
            vec![
                digest(&n("/bob/member/phone/32=chan/i")),
                digest(&n("/alice/member/tablet/32=chan/i")),
            ],
            vec![
                digest(&n("/carol/member/d/32=chan/i")),
                digest(&n("/dave/member/d/32=chan/i")),
                digest(&n("/bob/32=chan/i")),
                n("/bob/member/phone/32=chan"),
            ],
        ),
        Row::Context => (
            ["alice", "bob", "carol", "dave"]
                .map(|x| n(&format!("/{x}/32=trust-context")).append_version(1))
                .to_vec(),
            vec![n("/erin/32=trust-context").append_version(1)],
        ),
        Row::Certificate => (
            vec![
                n("/alice/KEY/1/self").append_version(1),
                n("/bob/member/phone/KEY/1/x").append_version(1),
                n("/carol/32=enc/KEY/1/x").append_version(1),
                n("/dave/member/d/KEY/1"),
            ],
            vec![
                n("/erin/member/d/KEY/1/x").append_version(1),
                n("/carol/32=enc/32=grant/1/2"),
                n("/carol/32=enc/1"),
                n("/bob/shared/KEY/a"),
                n("/bob/photos/of/KEY/a"),
            ],
        ),
        Row::Intro => {
            let at = |d: &str| digest(&n(d).append_component(kw("intro")));
            (
                vec![at("/alice/admin/laptop"), at("/alice/member/tablet")],
                vec![
                    at("/bob/member/phone"),
                    at("/alice/admin/phone"),
                    n("/alice/admin/laptop/32=intro"),
                    at("/alice/admin/laptop").append("more"),
                ],
            )
        }
    }
}

#[test]
fn js1_a_link_carries_this_and_nothing_more() {
    let named = |id: u8| PolicyId {
        owner: n("/alice"),
        pid: Name::root().append([id; 16]).append("photos"),
    };
    let (p, q) = (named(1), named(2));
    let set = |of: &[&str]| of.iter().map(|x| n(x)).collect::<BTreeSet<Name>>();
    let view = Collection {
        writers: set(&["/alice", "/bob"]),
        removed: set(&["/dave"]),
        readers: set(&["/carol"]),
        write: true,
        inviter: Some((n("/alice/member/tablet"), [0; 32])),
        ..collection_of(&p)
    };
    // Objects with the first id are this collection's, as far as the policy's index knows.
    let index = |x: &Name| x.components().iter().any(|c| c.value.as_ref() == [1; 16]);
    let this = n("/alice/admin/laptop");
    for row in Row::ALL {
        let (crosses, not) = beside(row, &p, &q);
        assert!(!crosses.is_empty() && !not.is_empty(), "{row:?}");
        for x in &crosses {
            assert_eq!(view.row(&this, x, &index), Some(row), "{x}");
            let whole = x.clone().append_implicit_digest([1; 32]);
            assert_eq!(view.row(&this, &whole, &index), Some(row), "{whole}");
        }
        for x in &not {
            assert_eq!(view.row(&this, x, &index), None, "beside {row:?}: {x}");
        }
    }
    // What this device asks for itself is any value of theirs.
    let any = |_: &Name| true;
    let mine = |x: &Name| view.row(&this, x, &any);
    assert_eq!(mine(&object("/bob", 2)), Some(Row::Value));
    assert_eq!(mine(&object("/carol", 2)), None);
    for x in [
        "/localhost/x",
        "/",
        "/bob",
        "/alice/32=cap/x",
        "/bob/32=data/x",
    ] {
        assert_eq!(mine(&n(x)), None, "{x}");
    }
}

#[tokio::test(start_paused = true)]
async fn js1_a_peer_gets_what_the_policy_s_index_knows() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let phone = let_in(&w, &laptop, &p, "bob", "phone", Role::Write).await;
    let q = laptop.plain("notes", &[]).await;
    let (mine, other) = (
        laptop.write(&p, "in").await.unwrap(),
        laptop.write(&q, "out").await.unwrap(),
    );
    laptop.policy.judge(&mine).await;
    laptop.policy.judge(&other).await;
    let s = laptop.joins.surface();
    let folder = p.prefix();
    until("the view names him", Duration::from_secs(5), async || {
        writers(&s, &p).contains(&n("/bob"))
    })
    .await;
    assert!(s.peer_may_ask(&folder, mine.name()));
    assert!(!s.peer_may_ask(&folder, other.name()));
    assert!(!s.peer_may_ask(&folder, &mine.object_prefix()));
    assert!(s.grant_carries(&folder, other.name()), "asked from here");
    assert!(!s.grant_carries(&n("/alice/32=data/x"), mine.name()));
    // Bob's side of the same link.
    let his = phone.joins.surface();
    let c = his.collection(&folder).unwrap();
    assert_eq!(c.inviter, Some((laptop.name(), laptop.kept.key.digest())));
    assert!(c.write);
    laptop.joins.close().await.unwrap();
    drop(laptop);
    assert!(!s.grant_carries(&folder, mine.name()));
}

/// What each side of a link takes from the other, and the paths each lays.
#[tokio::test(start_paused = true)]
async fn js1_what_a_peer_answers_and_where_it_is_asked() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let phone = let_in(&w, &laptop, &p, "bob", "phone", Role::Write).await;
    let carol = let_in(&w, &laptop, &p, "carol", "d", Role::Read).await;
    let (alices, bobs, carols) = (
        laptop.joins.surface(),
        phone.joins.surface(),
        carol.joins.surface(),
    );
    let folder = p.prefix();
    // Bob takes Carol's person in when he writes, and she his when she reads it.
    until("all know all", Duration::from_secs(60), async || {
        if phone.write(&p, "hello").await.is_err() || carols.routes().joined[0].persons.is_empty() {
            return false;
        }
        let all = [n("/alice"), n("/bob"), n("/carol")];
        for s in [&alices, &bobs, &carols] {
            let Some(c) = s.collection(&folder) else {
                return false;
            };
            if !all
                .iter()
                .all(|x| c.writers.contains(x) || c.readers.contains(x))
            {
                return false;
            }
        }
        bobs.routes().joined[0].persons == [n("/carol")]
    })
    .await;
    let newest = |x: &str| n(&format!("/{x}/32=trust-context/32=metadata"));
    let context = |x: &str| n(&format!("/{x}/32=trust-context")).append_version(4);
    let enc = |x: &str| n(&format!("/{x}/32=enc/KEY/1/x")).append_version(1);
    let of_policy = version(&folder);
    let takes = |s: &Surface, from: &str, yes: &[Name], no: &[Name]| {
        for (names, want) in [(yes, true), (no, false)] {
            for x in names {
                assert_eq!(s.peer_may_answer(&folder, &n(from), x), want, "{from}: {x}");
            }
        }
    };
    let (his, hers) = (object("/bob", 1), object("/carol", 1));
    takes(
        &alices,
        "/bob",
        &[newest("bob"), context("bob"), enc("bob"), his.clone()],
        &[
            of_policy.clone(),
            newest("alice"),
            newest("carol"),
            context("carol"),
            hers.clone(),
            object("/alice", 1),
            n("/alice/member/tablet/32=ntc/x/y"),
        ],
    );
    // A reader answers nothing of the collection.
    takes(
        &alices,
        "/carol",
        &[newest("carol"), enc("carol")],
        &[hers, his.clone(), of_policy.clone(), newest("bob")],
    );
    takes(
        &bobs,
        "/alice",
        &[
            of_policy,
            newest("alice"),
            context("carol"),
            object("/alice", 1),
        ],
        &[
            newest("carol"),
            his,
            context("bob"),
            enc("bob"),
            newest("bob"),
        ],
    );

    let joined = bobs.routes();
    assert!(joined.own.is_empty());
    let way = &joined.joined[0];
    assert_eq!(
        (way.inviter, &way.owner),
        (laptop.kept.key.digest(), &n("/alice"))
    );
    let lid = lid_of(&p);
    assert_eq!(
        way.owned,
        [
            n("/alice"),
            list_prefix(&n("/alice"), &lid),
            key_list_prefix(&n("/alice"), &lid),
            n("/alice/32=sync"),
        ]
    );
    // One who only reads needs no other reader.
    assert_eq!(carols.routes().joined[0].persons, [n("/bob")]);
    // And any device of the owner's finds the writers, whoever let them in.
    let _erin = let_in(&w, &laptop, &p, "erin", "d", Role::Write).await;
    let both = [n("/erin"), n("/bob")];
    until("Erin too", Duration::from_secs(5), async || {
        alices.routes().own == both
    })
    .await;
    let tablet = follower(&w, "tablet", &laptop, &p).await;
    let theirs = tablet.joins.surface();
    // A name that proves nothing is asked for only once its person is held.
    until("Bob", Duration::from_secs(5), async || {
        theirs.routes().own == [n("/bob")]
    })
    .await;
    take_in(&tablet.kept.keyring, &w.p("erin").contexts).await;
    until("known", Duration::from_secs(5), async || {
        theirs.routes().own == both
    })
    .await;
}

/// The table of another process, told what `dev`'s codes and joins say now, and `gone`.
fn table_of(dev: &Dev, gone: &[Departure]) -> Table {
    let s = dev.joins.surface();
    let mut all = vec![LinkChange::Reset];
    for (p, of) in s.collections() {
        let versions = dev.policy.versions(&p, None);
        let marks = (versions.iter()).flat_map(|(v, _)| {
            let payload = dev.joins.inner.payload_of(v.name());
            let payload = payload.map(|x| *x.first_chunk().unwrap());
            mark_of(v.name()).into_iter().chain(payload)
        });
        all.push(LinkChange::Collection((*of).clone()));
        all.push(LinkChange::Known {
            folder: of.folder.clone(),
            marks: marks.collect(),
        });
    }
    all.push(LinkChange::Routes(s.routes()));
    all.push(LinkChange::OpenUntil(s.open_until()));
    let gone = gone.iter().cloned().map(Entry::Departure);
    all.extend(gone.map(LinkChange::Entry));
    let sink: Sink = Box::new(|_, _, _| unreachable!("no peer tells anything here"));
    let table = Table::new(dev.name(), s.person().unwrap(), clock, sink);
    for c in encode(1, &all) {
        table.apply(&c).unwrap();
    }
    table
}

/// Beside every row and its nearest neighbours, what is really held: the links are answered
/// alike by the codes and joins and by a table told of them.
#[tokio::test(start_paused = true)]
async fn ta1_a_table_says_what_the_codes_and_joins_say() {
    set_clock(START);
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let phone = let_in(&w, &laptop, &p, "bob", "phone", Role::Write).await;
    let _carol = let_in(&w, &laptop, &p, "carol", "d", Role::Read).await;
    let q = laptop.plain("notes", &[]).await;
    let long = "x".repeat(3_000);
    let mut names = Vec::new();
    for of in [&p, &q] {
        for text in ["in", long.as_str()] {
            let v = laptop.write(of, text).await.unwrap();
            laptop.policy.judge(&v).await;
            let payload = laptop.joins.inner.payload_of(v.name());
            assert_eq!(payload.is_some(), text.len() > 1_024);
            if let Some(x) = payload {
                let base = ndn_object::pieces_base(&v.object_prefix(), &x);
                names.push(base.clone().append_segment(0));
                names.push(base);
            }
            names.push(v.object_prefix());
            names.push(v.name().clone());
        }
    }
    until("he has it", Duration::from_secs(30), async || {
        phone.policy.versions(&p, None).len() == laptop.policy.versions(&p, None).len()
    })
    .await;
    laptop.let_go(&p, &n("/carol")).await;
    until("she is told", Duration::from_secs(5), async || {
        laptop.told(|t| t.departures.len()) == 1
    })
    .await;
    for row in Row::ALL {
        for (a, b) in [(&p, &q), (&q, &p)] {
            let (yes, no) = beside(row, a, b);
            names.extend(yes.into_iter().chain(no));
        }
    }
    let ask = |d: &Dev| digest(&d.name().append_component(kw("intro")));
    names.extend([ask(&laptop), ask(&phone)]);
    let whole = |x: &Name| x.clone().append_implicit_digest([1; 32]);
    names.extend(names.clone().iter().map(whole));

    for d in [&laptop, &phone] {
        let gone = d.told(|t| t.departures.clone());
        let (s, t) = (d.joins.surface(), table_of(d, &gone));
        assert_eq!((s.open(), s.routes()), (t.open(), t.routes()));
        assert_eq!(s.person(), t.person());
        let mut told = [0; 5];
        for x in &names {
            let mut same = |i: usize, a: bool, b: bool| {
                assert_eq!(a, b, "{} at {i}: {x}", d.name());
                told[i] += usize::from(a);
            };
            same(0, s.carries(x), t.carries(x));
            for g in &gone {
                let v = &g.version;
                same(1, s.departure_carries(v, x), t.departure_carries(v, x));
            }
            for f in [&p.prefix(), &q.prefix()] {
                assert_eq!(s.collection(f), t.collection(f));
                same(2, s.grant_carries(f, x), t.grant_carries(f, x));
                same(3, s.peer_may_ask(f, x), t.peer_may_ask(f, x));
                for who in ["/alice", "/bob", "/carol", "/erin"].map(n) {
                    let of = |s: &dyn Surfaced| s.peer_may_answer(f, &who, x);
                    same(4, of(&s), of(&t));
                }
            }
        }
        let laptops = d.name() == laptop.name();
        assert!(told.iter().skip(2).all(|x| *x > 0), "{told:?}");
        assert!(told[..2].iter().all(|x| (*x > 0) == laptops), "{told:?}");
    }
}

fn writers(s: &Surface, p: &PolicyId) -> BTreeSet<Name> {
    let c = s.collection(&p.prefix());
    c.map(|c| c.writers).unwrap_or_default()
}

async fn made(dev: &Dev, p: &PolicyId, role: Role) -> Code {
    let offer = Offer {
        role,
        ..Offer::default()
    };
    dev.joins.invite(p, offer).await.unwrap()
}

async fn let_in(w: &World, by: &Dev, p: &PolicyId, who: &str, d: &str, role: Role) -> Dev {
    let code = made(by, p, role).await;
    let dev = w.device(who, d).await;
    dev.joins.join(&code.text).await.unwrap();
    dev
}

#[tokio::test(start_paused = true)]
async fn js2_strangers_only_while_a_code_tells_them_something() {
    set_clock(START);
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let s = laptop.joins.surface();
    let ask = digest(&laptop.name().append_component(kw("intro")));
    assert!(!s.open() && !s.carries(&ask));
    let hour = Offer {
        valid_for: Duration::from_secs(3_600),
        ..Offer::default()
    };
    let ticks = s.changes();
    let code = laptop.joins.invite(&p, hour.clone()).await.unwrap();
    assert!(s.open() && s.carries(&ask));
    assert!(ticks.has_changed().unwrap(), "links elsewhere are told");
    for x in [
        laptop.name().append_component(kw("intro")),
        ask.clone().append("more"),
        digest(&n("/alice/member/tablet/32=intro")),
        p.prefix().append("x"),
        ndn_cert::rdr_prefix(&n("/alice")),
        ndn_cert::rdr_prefix(&n("/alice")).append_component(kw("sync")),
        ndn_cert::rdr_prefix(&n("/bob")).append_version(1),
        n("/alice/member/tablet/KEY/1/CA").append_version(1),
        n("/alice/KEY/1/self").append_version(1),
        n("/bob/CA/KEY/1/self").append_version(1),
    ] {
        assert!(!s.carries(&x), "{x}");
    }
    // Who knows her by another root key asks for her line before he says who he is.
    let context = ndn_cert::rdr_prefix(&n("/alice")).append_version(2);
    let pointer = ndn_cert::rdr_metadata_name(&n("/alice"));
    assert!(s.carries(&context) && s.carries(&pointer));
    // And judges the answer by these, once he believes her.
    let ca = n("/alice/CA/KEY/1/root").append_version(1);
    let own = laptop.name().append("KEY").append("1").append("CA");
    let own = own.append_version(1);
    assert!(s.carries(&ca) && s.carries(&own));
    set_clock(START + HOUR + DAY - 1);
    assert!(s.open() && s.carries(&ask));
    set_clock(START + HOUR + DAY);
    assert!(!s.open() && ![&ask, &context, &ca, &own].iter().any(|x| s.carries(x)));

    set_clock(START + 2 * DAY);
    let code2 = laptop.joins.invite(&p, hour).await.unwrap();
    assert_ne!(code.id, code2.id);
    laptop.joins.close_code(&code2.id).await.unwrap();
    set_clock(START + 3 * DAY - 1);
    assert!(s.open());
    set_clock(START + 3 * DAY);
    assert!(!s.open());

    set_clock(START + 4 * DAY);
    let phone = let_in(&w, &laptop, &p, "bob", "phone", Role::Write).await;
    assert!(s.open(), "whoever else has the code is told it was used");
    set_clock(START + 6 * DAY);
    assert!(!s.open());
    drop(phone);
    set_clock(START);
}

#[tokio::test(start_paused = true)]
async fn js3_on_hold_nothing_ends() {
    let mut w = World::new().await;
    let (laptop, p) = w.alice().await;
    let phone = let_in(&w, &laptop, &p, "bob", "phone", Role::Write).await;
    let key = phone.kept.key.digest();
    hold(&mut w, &p);
    laptop.refresh().await;
    assert!(laptop.policy.on_hold(&p).await.unwrap());
    secs(30).await;
    let calm = |d: &Dev| {
        d.told(|t| assert!(t.revoked.is_empty() && t.departures.is_empty()));
        assert!(writers(&d.joins.surface(), &p).contains(&n("/alice")));
    };
    calm(&laptop);
    assert!(writers(&laptop.joins.surface(), &p).contains(&n("/bob")));
    calm(&phone);
    // The links know nothing after a restart, and are told again.
    laptop.told(|t| t.grants.clear());
    let laptop = laptop.restart().await;
    assert!(laptop.policy.on_hold(&p).await.unwrap());
    laptop.told(|t| {
        assert_eq!(t.grants.len(), 1);
        assert!(t.grants[0].key == key && t.grants[0].write);
        assert!(t.revoked.is_empty());
    });
    // What the links carry is known by the records, or the end of the hold would never come.
    let phone = phone.restart().await;
    for (d, other) in [(&laptop, "/bob"), (&phone, "/alice")] {
        assert!(
            writers(&d.joins.surface(), &p).contains(&n(other)),
            "{other}"
        );
        d.told(|t| assert!(t.carried.last().unwrap().contains(&n(other))));
    }
}

/// An owner lists names that cover everybody's.
#[tokio::test(start_paused = true)]
async fn js4_only_one_person_s_names_are_carried() {
    let w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let mut all = [n("/"), n("/user"), n("/erin"), n("/carol")];
    all.sort();
    let p = laptop.plain("notes", &all).await;
    let phone = let_in(&w, &laptop, &p, "bob", "phone", Role::Write).await;
    let only = BTreeSet::from([n("/alice"), n("/carol")]);
    until("carried", Duration::from_secs(5), async || {
        phone.told(|t| t.carried.last() == Some(&only))
    })
    .await;
    phone.joins.close().await.unwrap();
    assert_eq!(phone.told(|t| t.carried.pop()), Some(BTreeSet::new()));
}

#[tokio::test(start_paused = true)]
async fn js4_once_let_go_no_way_leads_to_the_others() {
    let w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let p = laptop.plain("notes", &[n("/carol")]).await;
    let phone = let_in(&w, &laptop, &p, "bob", "phone", Role::Write).await;
    let s = phone.joins.surface();
    until("a way to Carol", Duration::from_secs(5), async || {
        s.routes().joined[0].persons == [n("/carol")]
    })
    .await;
    laptop.let_go(&p, &n("/bob")).await;
    until("no way to Carol", Duration::from_secs(30), async || {
        s.routes().joined[0].persons.is_empty()
    })
    .await;
    assert!(s.routes().joined[0].owned.contains(&n("/alice")));
}

#[tokio::test(start_paused = true)]
async fn js4_granted_while_in_and_told_when_let_go() {
    set_clock(START);
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let phone = let_in(&w, &laptop, &p, "bob", "phone", Role::Read).await;
    let key = phone.kept.key.digest();
    let last = |d: &Dev| d.told(|t| t.grants.last().map(|g| (g.key, g.write)));
    assert_eq!(last(&laptop), Some((key, false)));
    let carried = |d: &Dev| d.told(|t| t.carried.last().cloned().unwrap());
    until("carried", Duration::from_secs(5), async || {
        carried(&laptop).contains(&n("/bob"))
    })
    .await;
    assert!(!carried(&laptop).contains(&n("/alice")));
    assert!(carried(&phone).contains(&n("/alice")));

    // A reader made a writer.
    let more = Admission {
        person: n("/bob"),
        write: true,
        readmit: Vec::new(),
    };
    laptop.access.admit(&p, &more).await.unwrap();
    until("he writes", Duration::from_secs(5), async || {
        last(&laptop) == Some((key, true))
    })
    .await;
    until("he knows", Duration::from_secs(30), async || {
        last(&phone) == Some((laptop.kept.key.digest(), true))
    })
    .await;

    laptop.let_go(&p, &n("/bob")).await;
    let version = laptop.heads(&p).await.remove(0).name().clone();
    until("told", Duration::from_secs(5), async || {
        laptop.told(|t| t.revoked == [(key, p.prefix())])
    })
    .await;
    laptop.told(|t| {
        assert_eq!(t.departures.len(), 1);
        let d = &t.departures[0];
        assert_eq!((d.key, &d.person, &d.version), (key, &n("/bob"), &version));
        assert_eq!(d.until_ms, START + 7 * DAY);
    });
    // Only the link back ends at his side, and what he holds stays.
    until("he knows", Duration::from_secs(30), async || {
        phone.told(|t| t.revoked == [(laptop.kept.key.digest(), p.prefix())])
    })
    .await;
    phone.told(|t| assert!(t.departures.is_empty()));
    assert_eq!(phone.joins.joined().len(), 1);

    // Told again after a restart, for seven days in all.
    let clear = |d: &Dev| {
        d.told(|t| {
            t.departures.clear();
            t.revoked.clear();
            t.grants.clear();
        });
    };
    clear(&laptop);
    set_clock(START + 6 * DAY);
    let laptop = laptop.restart().await;
    laptop.told(|t| {
        assert_eq!(t.departures[0].until_ms, START + 7 * DAY);
        assert_eq!((t.revoked.len(), t.grants.len()), (1, 0));
    });
    clear(&laptop);
    set_clock(START + 7 * DAY);
    let laptop = laptop.restart().await;
    laptop.told(|t| assert!(t.departures.is_empty() && t.grants.is_empty()));
    assert!(laptop.joins.codes().is_empty());
    set_clock(START);
}

/// Another device lets him go, and this one dies at any point of telling him.
#[tokio::test(start_paused = true)]
async fn js4_killed_while_it_ends() {
    set_clock(START);
    for k in 0..8 {
        let w = World::new().await;
        let (laptop, p) = w.alice().await;
        let _phone = let_in(&w, &laptop, &p, "bob", "phone", Role::Write).await;
        let tablet = follower(&w, "tablet", &laptop, &p).await;
        w.hub.online(&laptop.name(), false);
        tablet.let_go(&p, &n("/bob")).await;
        laptop.die_after(k);
        w.hub.online(&laptop.name(), true);
        secs(20).await;
        laptop.told(|t| t.departures.clear());
        let laptop = laptop.restart().await;
        laptop.notices.join(&p).await.unwrap();
        until("told", Duration::from_secs(40), async || {
            laptop.told(|t| !t.departures.is_empty())
        })
        .await;
        let until_ms = laptop.told(|t| t.departures.remove(0).until_ms);
        assert_eq!(until_ms, START + 7 * DAY, "{k}");
        set_clock(START + HOUR);
        laptop.told(|t| t.departures.clear());
        let laptop = laptop.restart().await;
        laptop.told(|t| assert_eq!(t.departures[0].until_ms, until_ms, "{k}"));
        set_clock(START);
        let of = laptop.joins.codes();
        assert!(of.iter().all(|c| matches!(c.state, CodeState::Used { .. })));
    }
}

/// Another device of the owner's that holds `p` and follows it.
async fn follower(w: &World, d: &str, from: &Dev, p: &PolicyId) -> Dev {
    let dev = w.device("alice", d).await;
    dev.take(from, p).await;
    dev.notices.join(p).await.unwrap();
    dev
}

/// Each of `by` lets its person in while nobody else hears of it. All are left offline.
async fn apart(w: &World, by: &[(&Dev, &str, &str)], p: &PolicyId) -> Vec<Dev> {
    by.iter().for_each(|(d, ..)| w.hub.online(&d.name(), false));
    let mut all = Vec::new();
    for (d, who, on) in by {
        w.hub.online(&d.name(), true);
        let dev = let_in(w, d, p, who, on, Role::Write).await;
        w.hub.online(&d.name(), false);
        w.hub.online(&dev.name(), false);
        all.push(dev);
    }
    all
}

/// `d` holds the encryption key of each who is let in.
async fn knows_all(w: &World, d: &Dev) {
    for x in ["bob", "carol", "dave"] {
        take_in(&d.kept.keyring, &w.p(x).contexts).await;
        d.objects.store().insert(w.p(x).enc[0].2.clone()).unwrap();
    }
}

fn pols(d: &Dev, p: &PolicyId) -> usize {
    d.policy.versions(p, Some(&p.pid)).len()
}

fn waits(d: &Dev) -> Vec<bool> {
    let all = d.joins.codes();
    all.iter().map(|c| c.waiting.is_some()).collect()
}

async fn one_again(all: &[&Dev], p: &PolicyId, who: &[Name]) {
    until("one list", Duration::from_secs(400), async || {
        for d in all {
            if d.heads(p).await.len() != 1 || d.writers(p).await != who {
                return false;
            }
        }
        true
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn js5_apart_and_both_hear_as_it_comes() {
    two_apart(false, false, First::Nobody, 1).await;
}

#[tokio::test(start_paused = true)]
async fn js5_apart_and_the_one_with_the_lowest_head_hears_first() {
    two_apart(true, false, First::Nobody, 1).await;
}

#[tokio::test(start_paused = true)]
async fn js5_apart_and_the_other_hears_first() {
    two_apart(false, true, First::Owners, 1).await;
}

/// The other has merged, and the one with the lowest head has the other's head before it has the
/// merge, as when whoever was let in there tells first how far they know it. So it merges as
/// well, at once, and the two are merged again.
#[tokio::test(start_paused = true)]
async fn js5_apart_and_the_other_s_merge_is_heard_late() {
    two_apart(false, true, First::Heads, 3).await;
}

/// Neither hears what the other made of it, so the split is there again one step on.
#[tokio::test(start_paused = true)]
async fn js5_apart_and_both_merge_at_once() {
    two_apart(true, true, First::Nobody, 3).await;
}

/// What comes before the rest once both let somebody in.
#[derive(Clone, Copy)]
enum First {
    /// Nothing.
    Nobody,
    /// The laptop and the tablet are online before whom they let in.
    Owners,
    /// The other's merge doesn't come until the one with the lowest head has merged.
    Heads,
}

/// The laptop let Bob in while the tablet let Carol in. The one whose head has the lowest name
/// and the other, as said here, hear of the other's before anyone is online again. `merges`
/// versions make it one.
async fn two_apart(lowest_hears: bool, other_hears: bool, first: First, merges: usize) {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let tablet = follower(&w, "tablet", &laptop, &p).await;
    let base = pols(&laptop, &p);
    let by = [(&laptop, "bob", "phone"), (&tablet, "carol", "d")];
    let joined = apart(&w, &by, &p).await;
    let is_lowest = laptop.heads(&p).await[0] < tablet.heads(&p).await[0];
    let (laptop_hears, tablet_hears) = match is_lowest {
        true => (lowest_hears, other_hears),
        false => (other_hears, lowest_hears),
    };
    // Beyond the two that let somebody in.
    let merged = |d: &Dev| pols(d, &p) - base - 2;
    let hear = async |d: &Dev, from: &Dev, hears: bool| {
        if hears {
            knows_all(&w, d).await;
            d.take_raw(from, &p.owner).await;
        }
    };
    tokio::join!(
        hear(&laptop, &tablet, laptop_hears),
        hear(&tablet, &laptop, tablet_hears)
    );
    let hearing = [(&laptop, laptop_hears), (&tablet, tablet_hears)];
    let hearing = hearing.map(|(d, hears)| hears.then_some(d));
    let mut firsts = Vec::new();
    for d in hearing.into_iter().flatten() {
        assert_eq!(merged(d), 0);
        let lowest = d.heads(&p).await.remove(0);
        let own = (d.policy.versions(&p, Some(&p.pid)).into_iter())
            .any(|(v, s)| v == lowest && s.key_digest == d.kept.key.digest());
        firsts.push((d, own));
    }
    secs(2).await;
    for (d, own) in &firsts {
        assert_eq!(
            merged(d),
            usize::from(*own),
            "at once if its head is lowest"
        );
    }
    secs(6).await;
    for (d, _) in &firsts {
        assert_eq!(merged(d), 1);
    }

    let all = [&laptop, &tablet, &joined[0], &joined[1]];
    let both = [n("/bob"), n("/carol")];
    match first {
        First::Nobody => {}
        First::Owners => {
            all[..2].iter().for_each(|d| w.hub.online(&d.name(), true));
            one_again(&all[..2], &p, &both).await;
        }
        First::Heads => {
            let (lowest, other) = match is_lowest {
                true => (&laptop, &tablet),
                false => (&tablet, &laptop),
            };
            let merge = other.heads(&p).await.remove(0);
            w.hub.lose(merge.name());
            all.iter().for_each(|d| w.hub.online(&d.name(), true));
            until("merged too", Duration::from_secs(60), async || {
                pols(lowest, &p) == base + 3
            })
            .await;
            w.hub.find_all();
        }
    }
    all.iter().for_each(|d| w.hub.online(&d.name(), true));
    one_again(&all, &p, &both).await;
    for (d, id) in [(&joined[0], "b"), (&joined[1], "c")] {
        until("both write", Duration::from_secs(60), async || {
            d.write(&p, id).await.is_ok()
        })
        .await;
    }
    secs(60).await;
    assert_eq!([merged(&laptop), merged(&tablet)], [merges; 2]);
    assert_eq!([waits(&laptop), waits(&tablet)], [[false], [false]]);
}

/// The tablet merges while nobody gives it Bob's key: its list names him without one. The laptop,
/// which let him in, makes the list anew once it has everybody's key, and not before.
#[tokio::test(start_paused = true)]
async fn js5_a_list_that_left_somebody_without_a_key() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let tablet = follower(&w, "tablet", &laptop, &p).await;
    let by = [(&laptop, "bob", "phone"), (&tablet, "carol", "d")];
    let joined = apart(&w, &by, &p).await;
    let (bob, carol) = (n("/bob"), n("/carol"));
    w.hub.hide(&bob);
    tablet.take_raw(&laptop, &p.owner).await;
    until("merged", Duration::from_secs(60), async || {
        tablet.heads(&p).await.len() == 1
    })
    .await;
    assert_eq!(tablet.access.keyless(&p).await, Ok(vec![bob.clone()]));

    // Hers is what the laptop lacks: his alone would take hers away.
    w.hub.hide(&carol);
    let signed = [laptop.signed(&p), tablet.signed(&p)];
    laptop.take_raw(&tablet, &p.owner).await;
    secs(120).await;
    assert_eq!([laptop.signed(&p), tablet.signed(&p)], signed);
    let why = laptop.joins.codes()[0].waiting.clone().unwrap().why;
    assert!(why.contains(&carol.to_string()), "{why}");

    [&bob, &carol].iter().for_each(|x| w.hub.show(x));
    let all = [&laptop, &tablet, &joined[0], &joined[1]];
    all.iter().for_each(|d| w.hub.online(&d.name(), true));
    until(
        "one list opens for all",
        Duration::from_secs(400),
        async || {
            let head = laptop.heads(&p).await;
            for d in all {
                if d.heads(&p).await != head || d.access.keyless(&p).await != Ok(Vec::new()) {
                    return false;
                }
            }
            head.len() == 1
        },
    )
    .await;
    one_again(&all, &p, &[bob, carol]).await;
    secs(600).await;
    let more = [laptop.signed(&p), tablet.signed(&p)];
    assert_eq!(waits(&laptop), [false]);
    secs(600).await;
    assert_eq!(
        [laptop.signed(&p), tablet.signed(&p)],
        more,
        "and that is all"
    );
}

/// The laptop brings Bob back while the tablet, whose list still lets him go, lets Carol in: the
/// list made of the two has both. Dave stays in throughout: what was made of a list that names
/// nobody is a person's to settle.
#[tokio::test(start_paused = true)]
async fn js5_brought_back_while_another_was_let_in() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let phone = let_in(&w, &laptop, &p, "bob", "phone", Role::Write).await;
    let daves = let_in(&w, &laptop, &p, "dave", "d", Role::Write).await;
    let bob = n("/bob");
    laptop.let_go(&p, &bob).await;
    until("he knows", Duration::from_secs(30), async || {
        phone.policy.removed(&p).await.unwrap().contains(&bob)
    })
    .await;
    let tablet = follower(&w, "tablet", &laptop, &p).await;
    w.hub.online(&tablet.name(), false);
    let back = Offer {
        readmit: Some(bob.clone()),
        ..Offer::default()
    };
    let code = laptop.joins.invite(&p, back).await.unwrap();
    phone.joins.join(&code.text).await.unwrap();
    for d in [&laptop, &phone, &daves] {
        w.hub.online(&d.name(), false);
    }
    let carols = apart(&w, &[(&tablet, "carol", "d")], &p).await;
    let mut who = [n("/carol"), n("/dave")];
    who.sort();
    assert_eq!(tablet.writers(&p).await, who);

    // The laptop, whose code brought him back, makes one of both.
    knows_all(&w, &laptop).await;
    laptop.take_raw(&tablet, &p.owner).await;
    let mut who = [bob, n("/carol"), n("/dave")];
    who.sort();
    one_again(&[&laptop], &p, &who).await;
    let all = [&laptop, &tablet, &phone, &daves, &carols[0]];
    all.iter().for_each(|d| w.hub.online(&d.name(), true));
    one_again(&all, &p, &who).await;
    // The list names him too, and he opens it once his key packet is there.
    until("he opens it", Duration::from_secs(60), async || {
        let r = phone.access.readers(&p).await;
        r.is_ok_and(|r| {
            r.agreed
                .into_iter()
                .map(|r| r.person)
                .eq(who.iter().cloned())
        })
    })
    .await;
}

/// Splits that only a person settles: nothing is signed, and each code says so.
#[tokio::test(start_paused = true)]
async fn js5_a_deeper_split_stays() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let tablet = follower(&w, "tablet", &laptop, &p).await;
    let by = [
        (&laptop, "bob", "phone"),
        (&laptop, "carol", "d"),
        (&tablet, "dave", "d"),
    ];
    let joined = apart(&w, &by, &p).await;
    let signed = [laptop.signed(&p), tablet.signed(&p)];
    for d in [&laptop, &tablet] {
        w.hub.online(&d.name(), true);
    }
    until("each says so", Duration::from_secs(60), async || {
        waits(&laptop) == [true, true] && waits(&tablet) == [true]
    })
    .await;
    secs(900).await;
    assert_eq!([laptop.signed(&p), tablet.signed(&p)], signed);
    assert_eq!(laptop.heads(&p).await.len(), 2);
    let why = laptop.joins.codes()[0].waiting.clone().unwrap().why;
    assert!(why.contains("look at both lists and settle it"), "{why}");
    // Tried at 5 s, 10, 20 … and then each five minutes.
    let tries = tablet.told(|t| t.refreshed);
    assert!((5..=14).contains(&tries), "{tries}");
    drop(joined);
}

#[tokio::test(start_paused = true)]
async fn js5_three_devices_that_merged_different_heads() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let tablet = follower(&w, "tablet", &laptop, &p).await;
    let third = follower(&w, "phone", &laptop, &p).await;
    let by = [
        (&laptop, "bob", "phone"),
        (&tablet, "carol", "d"),
        (&third, "dave", "d"),
    ];
    let joined = apart(&w, &by, &p).await;
    knows_all(&w, &laptop).await;
    knows_all(&w, &tablet).await;
    // The laptop hears of the tablet's head, and the tablet of the third's.
    let (a, b) = (&p.owner, &p.owner);
    tokio::join!(laptop.take_raw(&tablet, a), tablet.take_raw(&third, b));
    secs(8).await;
    assert_eq!(laptop.heads(&p).await.len(), 1);
    assert_eq!(tablet.heads(&p).await.len(), 1);
    let all = [&laptop, &tablet, &third];
    let signed = all.map(|d| d.signed(&p));
    all.iter().for_each(|d| w.hub.online(&d.name(), true));
    // Before a device has fetched what the others signed it says that this is missing.
    until("each says so", Duration::from_secs(120), async || {
        all.iter().all(|d| {
            let codes = d.joins.codes();
            let why = codes[0].waiting.as_ref();
            why.is_some_and(|w| w.why.contains("in different ways"))
        })
    })
    .await;
    secs(900).await;
    assert_eq!(all.map(|d| d.signed(&p)), signed);
    drop(joined);
}

#[tokio::test(start_paused = true)]
async fn js5_nothing_is_merged_without_the_owner_s_context() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let tablet = follower(&w, "tablet", &laptop, &p).await;
    let by = [(&laptop, "bob", "phone"), (&tablet, "carol", "d")];
    let _joined = apart(&w, &by, &p).await;
    laptop.told(|t| {
        t.no_refresh = true;
        t.refreshed = 0;
    });
    let signed = laptop.signed(&p);
    laptop.take_raw(&tablet, &p.owner).await;
    secs(120).await;
    assert_eq!(laptop.signed(&p), signed);
    assert_eq!(waits(&laptop), [true]);
    let why = laptop.joins.codes()[0].waiting.clone().unwrap().why;
    assert_eq!(why, "no fresh context");
    let tries = laptop.told(|t| t.refreshed);
    assert!((4..=6).contains(&tries), "{tries}");
    laptop.told(|t| t.no_refresh = false);
    until("merged", Duration::from_secs(200), async || {
        laptop.heads(&p).await.len() == 1
    })
    .await;
    until("settled", Duration::from_secs(5), async || {
        waits(&laptop) == [false]
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn js5_a_reader_dropped_on_purpose_stays_out() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let carol = let_in(&w, &laptop, &p, "carol", "d", Role::Read).await;
    let tablet = follower(&w, "tablet", &laptop, &p).await;
    let signed = laptop.signed(&p);
    tablet.access.change_list(&p, Vec::new()).await.unwrap();
    let version = tablet.heads(&p).await.remove(0).name().clone();
    let key = carol.kept.key.digest();
    until("she is out", Duration::from_secs(60), async || {
        laptop.told(|t| t.revoked == [(key, p.prefix())])
    })
    .await;
    secs(600).await;
    assert_eq!(laptop.signed(&p), signed);
    assert!(laptop.readers(&p).await.is_empty());
    laptop.told(|t| assert_eq!(t.departures[0].version, version));
}

/// The tablet drops a reader the laptop let in, while the laptop changes the list too.
#[tokio::test(start_paused = true)]
async fn js5_a_reader_dropped_while_the_list_was_changed_elsewhere() {
    for lets_in in [true, false] {
        let w = World::new().await;
        let (laptop, p) = w.alice().await;
        let _carol = let_in(&w, &laptop, &p, "carol", "d", Role::Read).await;
        let tablet = follower(&w, "tablet", &laptop, &p).await;
        knows_all(&w, &laptop).await;
        knows_all(&w, &tablet).await;
        for d in [&laptop, &tablet] {
            w.hub.online(&d.name(), false);
        }
        tablet.access.change_list(&p, Vec::new()).await.unwrap();
        let _bob = match lets_in {
            true => apart(&w, &[(&laptop, "bob", "phone")], &p).await,
            false => {
                let list = ["/carol", "/dave"].map(|x| reader(&n(x)));
                laptop.access.change_list(&p, list.into()).await.unwrap();
                Vec::new()
            }
        };
        let signed = laptop.signed(&p);
        for d in [&laptop, &tablet] {
            w.hub.online(&d.name(), true);
        }
        if lets_in {
            one_again(&[&laptop, &tablet], &p, &[n("/bob")]).await;
            secs(600).await;
            assert_eq!(laptop.readers(&p).await, [n("/bob")]);
            assert_eq!(tablet.readers(&p).await, [n("/bob")]);
        } else {
            let waiting = || laptop.joins.codes()[0].waiting.clone();
            until("it says so", Duration::from_secs(60), async || {
                waiting().is_some()
            })
            .await;
            let why = waiting().unwrap().why;
            assert!(why.contains(&n("/carol").to_string()), "{why}");
            secs(600).await;
            assert_eq!(laptop.signed(&p), signed);
            laptop.told(|t| assert!(t.revoked.is_empty() && t.departures.is_empty()));
        }
    }
}

/// A merge was begun for Carol while she was in; meanwhile the tablet's head came, whose list
/// dropped her.
#[tokio::test(start_paused = true)]
async fn js5_a_merge_under_way_lets_in_nobody_dropped_since() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let _carol = let_in(&w, &laptop, &p, "carol", "d", Role::Read).await;
    let tablet = follower(&w, "tablet", &laptop, &p).await;
    knows_all(&w, &laptop).await;
    knows_all(&w, &tablet).await;
    for d in [&laptop, &tablet] {
        w.hub.online(&d.name(), false);
    }
    tablet.access.change_list(&p, Vec::new()).await.unwrap();
    let list = ["/carol", "/dave"].map(|x| reader(&n(x)));
    laptop.access.change_list(&p, list.into()).await.unwrap();
    laptop.take(&tablet, &p).await;
    assert_eq!(laptop.heads(&p).await.len(), 2);
    let signed = laptop.signed(&p);
    let begun = Admission {
        person: n("/carol"),
        write: false,
        readmit: Vec::new(),
    };
    let done = laptop.joins.inner.merge_for(&p, &begun).await;
    assert_eq!(done, Ok(None));
    assert_eq!(laptop.signed(&p), signed);
}

#[tokio::test(start_paused = true)]
async fn js6_who_may_say_that_one_is_let_go() {
    let w = World::new().await;
    let (laptop, p) = w.alice().await;
    let phone = let_in(&w, &laptop, &p, "bob", "phone", Role::Write).await;
    let q = laptop.plain("notes", &[]).await;
    w.hub.online(&laptop.name(), false);
    laptop.let_go(&p, &n("/bob")).await;
    let version = laptop.heads(&p).await.remove(0).name().clone();
    let elsewhere = laptop.heads(&q).await.remove(0).name().clone();
    let list = laptop.policy.acl_of(&laptop.heads(&p).await[0]).unwrap();
    let s = phone.joins.surface();
    let folder = p.prefix();
    let followed = phone.told(|t| t.followed.len());
    let (tablet, carol) = (n("/alice/member/tablet"), n("/carol/member/d"));
    for (from, folder, v) in [
        (&carol, &folder, &version),
        (&p.owner, &folder, &version),
        (&tablet, &folder, &elsewhere),
        (&tablet, &q.prefix(), &elsewhere),
        (&tablet, &folder, &list),
        (&tablet, &folder, &folder),
    ] {
        let r = s.take_departure(from, folder, v).await;
        assert_reason(r, FixRequest, 162);
    }
    assert_eq!(phone.told(|t| t.followed.len()), followed);

    // It counts as what it is, whoever of the owner's devices says so.
    w.hub.online(&laptop.name(), true);
    s.take_departure(&tablet, &folder, &version).await.unwrap();
    assert!(phone.policy.removed(&p).await.unwrap().contains(&n("/bob")));

    // Until he knows, the link carries that version, its pieces, and who the owner is.
    let l = laptop.joins.surface();
    assert!(l.departure_carries(&version, &version));
    let whole = version.clone().append_implicit_digest([1; 32]);
    assert!(l.departure_carries(&version, &whole));
    for x in ["/alice/32=trust-context", "/alice/member/tablet/KEY/1/x"] {
        assert!(
            l.departure_carries(&version, &n(x).append_version(1)),
            "{x}"
        );
    }
    for x in [
        elsewhere,
        list.clone(),
        n("/bob/KEY/1"),
        p.prefix(),
        object("/alice", 1),
    ] {
        assert!(!l.departure_carries(&version, &x), "{x}");
    }
    assert!(!l.departure_carries(&list, &list));
}

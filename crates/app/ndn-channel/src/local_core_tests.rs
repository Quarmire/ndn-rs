//! The channels over a real data core: real policies, lists, keys and objects of several devices.

use std::sync::Arc;

use bytes::Bytes;
use ndn_access::LetGo;
use ndn_object::{KIND_DATA_MIN, KIND_SAID_AGAIN, VersionName};
use ndn_packet::encode::InterestBuilder;
use ndn_packet::{Name, NameComponent};
use ndn_policy::{CutBound, PolicyId, Removal};
use ndn_refusal::{NextStep, Refused};
use ndn_signer::StreamKey;
use ndn_transport::SideKind;

use crate::api::{Channels, Mode, Select};
use crate::carrier_kit::{Link, LinkConfig};
use crate::core::{Core, Object};
use crate::data_kit::{Dev, Key, People, forged, readers};
use crate::frame::{Header, open};
use crate::items::Items;
use crate::kit::*;
use crate::rt::Instant;
use crate::task::Hub;
use crate::wire::ChannelMode;

const LAPTOP: &str = "/alice/admin/laptop";
const PHONE: &str = "/alice/admin/phone";
const BOB: &str = "/bob/member/phone";
const CAROL: &str = "/carol/member/phone";

fn n(name: &str) -> Name {
    name.parse().unwrap()
}

fn hub_of(dev: &Dev, conn: &Arc<FakeConn>) -> Arc<Hub> {
    Hub::over(
        dev.core.clone(),
        Arc::clone(&dev.signer),
        conn.clone(),
        dev.key.who().device,
        clock,
        Box::new(Bars::default()),
    )
}

async fn channels_of(dev: &Dev) -> Arc<Channels> {
    let conn = Arc::new(FakeConn::default());
    let signer = Arc::clone(&dev.signer);
    let opened = Channels::open(dev.core.clone(), signer, conn, dev.key.who().device, clock);
    opened.await.unwrap()
}

async fn all_of(channels: &Arc<Channels>, p: &PolicyId) -> Items {
    let what = Select::Prefix(Name::root());
    channels.at(p).get(what).await.unwrap()
}

fn reason<T: std::fmt::Debug>(got: Result<T, Refused>) -> (NextStep, u8) {
    let why = got.unwrap_err();
    (why.reason.next(), why.reason.n())
}

/// Let `person`, who wrote nothing, go from `p`.
async fn let_go(owner: &Dev, p: &PolicyId, person: &str) -> LetGo {
    let bound = CutBound {
        held_before_ms: None,
        upto: vec![(
            StreamKey {
                key_digest: [1; 32],
                pid: p.pid.clone(),
                lane: 0,
            },
            0,
        )],
    };
    let done = owner.access.let_go(p, &n(person), bound, &[]).await;
    done.unwrap()
}

/// The full name of a version of `p`'s policy that nobody has.
async fn absent(dev: &Dev, p: &PolicyId) -> Name {
    let digest = Bytes::from_static(&[9; 32]);
    let prefix = dev.head(p).await.object_prefix();
    prefix
        .append_component(NameComponent::new(162, digest))
        .append_implicit_digest([9; 32])
}

/// `p` goes on hold at `dev`: Alice's phone is revoked, and a version its cut keeps is not here.
async fn on_hold(people: &People, dev: &Dev, p: &PolicyId) {
    let keeps = [absent(dev, p).await];
    dev.adopt(&people.context("alice", 2, &[people.key(PHONE)], &keeps));
    dev.refresh().await;
    assert!(dev.policy.on_hold(p).await.unwrap());
}

/// Whether the device of `key` may send and may listen in `p`, as `dev` knows it.
async fn may(dev: &Dev, p: &PolicyId, key: &Key) -> (bool, bool) {
    let hub = hub_of(dev, &Arc::default());
    let (parties, _) = dev.core.parties(p).await.unwrap();
    let (who, now) = (key.who(), Instant::now());
    let sends = parties.writers.contains(&who.person) && hub.stands(&who, now).is_ok();
    (sends, hub.may_listen(&parties, &who, now).is_some())
}

/// Who may send and who may listen, in a collection without a list and in one with one: writers
/// both, readers listen where there is a list; never a guest, a node, a stranger, or a key that does
/// not stand.
#[tokio::test(start_paused = true)]
async fn who_may_take_part() {
    let mut people = People::new().await;
    people.ending("/dave/member/phone", clock() + 60_000).await;
    let (hub, watch) = ("/carol/member/hub", "/carol/member/watch");
    let laptop = people.device(LAPTOP, &[]).await;
    let plain = laptop.create("notes", &["/bob", "/dave"]).await;
    let sealed = laptop.create_shared("photos", &["/bob"]).await;
    let list = readers(&["/bob", "/carol"]);
    laptop.access.create_list(&sealed, list).await.unwrap();
    let both = async |device: &str| {
        let key = people.key(device);
        [
            may(&laptop, &plain, key).await,
            may(&laptop, &sealed, key).await,
        ]
    };
    let (no, all, listens) = ((false, false), (true, true), (false, true));
    for own in [LAPTOP, PHONE, BOB, "/bob/member/tablet"] {
        assert_eq!(both(own).await, [all, all], "{own}");
    }
    for own in ["/bob/guest/visitor", "/bob/node/box"] {
        assert_eq!(both(own).await, [no, no], "{own}");
    }
    for own in [CAROL, watch] {
        assert_eq!(both(own).await, [no, listens], "{own}");
    }
    assert_eq!(both("/dave/member/phone").await, [all, no]);
    after(61_000).await;
    assert_eq!(both("/dave/member/phone").await, [no, no], "it has ended");

    // A mark ticks nothing: the epoch says it.
    let (epoch, moved) = (laptop.core.epoch_of(&plain), laptop.core.moved());
    let before = epoch();
    let tablet = people.key("/bob/member/tablet");
    laptop.validator.suspect(&tablet.0, 1).unwrap();
    assert!(epoch() > before);
    assert!(!moved.has_changed().unwrap());
    assert_eq!(both("/bob/member/tablet").await, [no, no]);
    assert_eq!(both(BOB).await, [all, all]);

    // A key that is revoked, and one it certified. That does tick, though no policy moved.
    let mut moved = laptop.core.moved();
    moved.borrow_and_update();
    let before = epoch();
    laptop.adopt(&people.context("carol", 2, &[people.key(hub)], &[]));
    assert!(epoch() > before);
    assert!(moved.has_changed().unwrap());
    for own in [hub, watch] {
        assert_eq!(both(own).await, [no, no], "{own}");
    }
    assert_eq!(both(CAROL).await, [no, listens]);

    // The certificate between a key and its root is missing, and Carol revoked something: it may be
    // that one.
    let other = people.device(PHONE, &[people.key(hub)]).await;
    other.take(&laptop).await;
    assert_eq!(may(&other, &sealed, people.key(watch)).await, listens);
    other.adopt(&people.context("carol", 2, &[people.key(CAROL)], &[]));
    assert_eq!(may(&other, &sealed, people.key(watch)).await, no);
}

/// Two of the owner's devices change the readers at once: who only one names does not listen, and
/// whom one let go never does.
#[tokio::test(start_paused = true)]
async fn readers_are_who_every_list_names() {
    let people = People::new().await;
    let laptop = people.device(LAPTOP, &[]).await;
    let phone = people.device(PHONE, &[]).await;
    let p = laptop.create_shared("photos", &[]).await;
    let three = readers(&["/bob", "/carol", "/dave"]);
    laptop.access.create_list(&p, three).await.unwrap();
    phone.take(&laptop).await;
    let_go(&laptop, &p, "/carol").await;
    let two = readers(&["/bob", "/carol"]);
    phone.access.change_list(&p, two).await.unwrap();
    laptop.take(&phone).await;
    phone.take(&laptop).await;
    assert_eq!(phone.policy.policy_heads(&p).await.unwrap().len(), 2);
    for dev in [&laptop, &phone] {
        let (parties, _) = dev.core.parties(&p).await.unwrap();
        assert_eq!(parties.readers.into_iter().collect::<Vec<_>>(), [n("/bob")]);
    }
    // A removal of its own, beside a list that still names her.
    let q = laptop.create_shared("films", &[]).await;
    let two = readers(&["/bob", "/carol"]);
    laptop.access.create_list(&q, two).await.unwrap();
    laptop
        .change(&q, |body| {
            body.removes = vec![Removal {
                person: n("/carol"),
                rid: [1; 16],
                cuts: Vec::new(),
            }];
        })
        .await;
    let (parties, _) = laptop.core.parties(&q).await.unwrap();
    assert_eq!(parties.readers.into_iter().collect::<Vec<_>>(), [n("/bob")]);
}

/// Nobody's right is known without a policy, while a list does not open, and on hold.
#[tokio::test(start_paused = true)]
async fn what_is_not_decided_is_said_so() {
    let people = People::new().await;
    let laptop = people.device(LAPTOP, &[]).await;
    let bob = people.device(BOB, &[]).await;
    let dave = people.device("/dave/member/phone", &[]).await;
    let p = laptop.create_shared("photos", &["/bob"]).await;
    let undecided = (NextStep::RetryLater, 128);
    assert_eq!(reason(bob.core.parties(&p).await), undecided);
    assert_eq!(reason(bob.core.may_read(&p).await), undecided);
    bob.take(&laptop).await;
    // For few, says its name, and its list isn't here.
    assert_eq!(reason(bob.core.parties(&p).await), undecided);
    assert_eq!(reason(bob.core.may_read(&p).await), undecided);
    laptop
        .access
        .create_list(&p, readers(&["/bob"]))
        .await
        .unwrap();
    dave.take(&laptop).await;
    assert_eq!(reason(dave.core.parties(&p).await), undecided);
    let not = (NextStep::AskOwner, 129);
    assert_eq!(reason(dave.core.may_read(&p).await), not);
    // Everything but the list itself.
    let list =
        |full: &Name| (full.components().iter()).any(|c| c.typ == 32 && c.value[..] == *b"acl");
    bob.take_but(&laptop, list).await;
    assert_eq!(reason(bob.core.parties(&p).await), undecided);
    assert_eq!(reason(bob.core.may_read(&p).await), undecided);
    bob.take(&laptop).await;
    bob.core.parties(&p).await.unwrap();
    assert_eq!(bob.core.may_read(&p).await, Ok(()));
    // On hold it can be read, and nothing is found.
    laptop.seal(&p, Some("/a"), &[], b"a").await;
    laptop.refresh().await;
    assert_eq!(objects(&laptop, &p).await.len(), 1);
    on_hold(&people, &laptop, &p).await;
    assert_eq!(reason(laptop.core.parties(&p).await), undecided);
    assert_eq!(laptop.core.may_read(&p).await, Ok(()));
    assert_eq!(laptop.core.objects(&p, None).await, Ok(None));
    assert_eq!(laptop.core.objects(&p, Some(&[])).await, Ok(None));
}

/// Carol is let go, or left off the next list, by another device of the owner, and that is stored
/// here while the parties are read: the answer is of one state, the one it names.
#[tokio::test(start_paused = true)]
async fn the_parties_are_of_one_state() {
    let people = People::new().await;
    let laptop = Arc::new(people.device(LAPTOP, &[]).await);
    let phone = Arc::new(people.device(PHONE, &[]).await);
    let p = laptop.create_shared("photos", &[]).await;
    let two = readers(&["/bob", "/carol"]);
    laptop.access.create_list(&p, two).await.unwrap();
    phone.take(&laptop).await;
    let_go(&phone, &p, "/carol").await;
    let (to, from) = (Arc::clone(&laptop), Arc::clone(&phone));
    *laptop.meets.lock() = Some(Box::pin(async move { to.take_but(&from, |_| false).await }));
    let epoch = laptop.core.epoch_of(&p);
    let before = epoch();
    let (parties, at) = laptop.core.parties(&p).await.unwrap();
    assert!(at > before);
    assert_eq!(at, epoch());
    assert_eq!(parties.readers.into_iter().collect::<Vec<_>>(), [n("/bob")]);
}

/// The removal of a reader, or a list without them, by another device of the owner is stored, and
/// nothing else is called. Messages wait in both lanes, another is emitted, and the task has not
/// run: no frame of them ever opens under the key she holds.
#[tokio::test(start_paused = true)]
async fn no_frame_opens_for_a_reader_whose_removal_is_stored() {
    for removal in [true, false] {
        let people = People::new().await;
        let laptop = people.device(LAPTOP, &[]).await;
        let phone = people.device(PHONE, &[]).await;
        let p = laptop.create_shared("photos", &[]).await;
        let two = readers(&["/bob", "/carol"]);
        laptop.access.create_list(&p, two).await.unwrap();
        phone.take(&laptop).await;
        // The laptop has judged all it holds: nothing moves by itself from here on.
        laptop.refresh().await;
        after(1_000).await;

        let link = Link::new(LinkConfig {
            datagram_capacity: 100_000,
            stream_window: 1,
            ..LinkConfig::default()
        });
        let hub = hub_of(&laptop, &Arc::default());
        hub.tx.carrier.set(link.clone());
        let mode = ChannelMode::Latest;
        let (_, tx) = hub.sender(&p, mode).await.unwrap();
        let me = laptop.key.who();
        let carol = people.key(CAROL).who();
        let old = admit(&hub, &p, &tx, mode, &me, (&carol, false, None));
        let put = async |path: &str, octets: usize| {
            let (path, bytes) = (n(path), Bytes::from(vec![7; octets]));
            let now = Instant::now();
            tx.emit(&path, &bytes, Mode::Latest, now).await.unwrap();
        };
        put("/first", 1).await;
        after(50).await;
        let _ = link.take_datagrams();
        link.set_full(true);
        put("/a", 1).await;
        put("/b", 20_000).await;
        after(1).await;
        assert!(tx.pending() >= 1);

        if removal {
            let_go(&phone, &p, "/carol").await;
        } else {
            let one = readers(&["/bob"]);
            phone.access.change_list(&p, one).await.unwrap();
        }
        laptop.take_but(&phone, |_| false).await;
        link.set_full(false);
        let later = {
            let tx = Arc::clone(&tx);
            tokio::spawn(async move {
                let (bytes, now) = (Bytes::from_static(b"x"), Instant::now());
                let emission = tx.emit(&n("/c"), &bytes, Mode::Latest, now).await;
                emission.unwrap();
            })
        };
        let mut before = Vec::new();
        for _ in 0..5 {
            after(1).await;
            before.extend(link.take_datagrams());
            before.extend(link.take_stream());
        }
        // The greeting and a checkpoint stood before the messages in the stream.
        let message = |frame: &Bytes| Header::decode(frame).unwrap().kind == SideKind::Data;
        assert!(!before.iter().any(message), "sealed before anybody judged");
        assert!(tx.pending() >= 3);
        assert!(!later.is_finished());

        hub.pass(Instant::now()).await;
        later.await.unwrap();
        let mut sent = Vec::new();
        for _ in 0..20 {
            after(5).await;
            sent.extend(link.take_datagrams());
            sent.extend(link.take_stream());
        }
        let cipher = old.cipher();
        let hers = |frame: &&Bytes| open(&cipher, (*frame).clone(), 1 << 21).is_ok();
        assert!(sent.len() >= 2, "{}", sent.len());
        assert_eq!(sent.iter().filter(hers).count(), 0, "Carol reads on");
        assert_eq!(hub.stats.rekeys.get(), 1);
    }
}

async fn objects(dev: &Dev, p: &PolicyId) -> Vec<Object> {
    let found = dev.core.objects(p, None).await;
    let mut found = found.unwrap().unwrap();
    found.objects.sort_by(|a, b| a.path.cmp(&b.path));
    found.objects
}

fn paths(objects: &[Object]) -> Vec<String> {
    objects.iter().map(|o| o.path.to_string()).collect()
}

/// A plain object lies where its name says below the collection's, a sealed one where its winning
/// head says. One elsewhere, or sealed without a path, lies nowhere.
#[tokio::test(start_paused = true)]
async fn where_an_object_lies() {
    let people = People::new().await;
    let laptop = people.device(LAPTOP, &[]).await;
    let bob = people.device(BOB, &[]).await;
    let plain = laptop.create("notes", &[]).await;
    let other = laptop.create("other", &[]).await;
    let first = laptop.put(&plain, "/a/b", &[], b"one").await;
    laptop.put(&plain, "/a", &[], b"two").await;
    laptop.put(&other, "/x", &[], b"three").await;
    laptop.refresh().await;
    let found = objects(&laptop, &plain).await;
    assert_eq!(paths(&found), ["/a", "/a/b"]);
    let ab = &found[1];
    assert_eq!((ab.stands.by.clone(), ab.removed), (n("/alice"), false));
    assert_eq!(ab.stands.device, laptop.key.who().device);
    assert_eq!(ab.stands.heads, std::slice::from_ref(&first));
    let removal = laptop.put(&plain, "/a/b", &[&first], b"").await;
    laptop.refresh().await;
    let found = objects(&laptop, &plain).await;
    assert_eq!(found[1].stands.version, removal);
    assert!(found[1].removed && !found[0].removed);

    let p = laptop.create_shared("photos", &[]).await;
    let one = readers(&["/bob"]);
    laptop.access.create_list(&p, one).await.unwrap();
    let v = laptop.seal(&p, Some("/album/1"), &[], b"cat").await;
    laptop.seal(&p, None, &[], b"nowhere").await;
    let long = format!("/{}", "a".repeat(252));
    let too_long = format!("/{}", "a".repeat(256));
    laptop.seal(&p, Some(&long), &[], b"long").await;
    laptop.seal(&p, Some(&too_long), &[], b"longer").await;
    bob.take(&laptop).await;
    assert_eq!(paths(&objects(&bob, &p).await), ["/album/1", &long]);
    assert_eq!(bob.core.value(&p, &v, false).await.unwrap(), "cat");
    let gone = laptop.seal(&p, Some("/album/1"), &[&v], b"").await;
    bob.take(&laptop).await;
    let found = objects(&bob, &p).await;
    assert!(found[0].removed && !found[1].removed);
    assert_eq!(bob.core.value(&p, &gone, false).await.unwrap(), "");
}

/// A version is admitted while what stands of its object is read: it stands, and the object is not
/// said to be gone.
#[tokio::test(start_paused = true)]
async fn a_version_that_comes_while_its_object_is_read_stands() {
    let people = People::new().await;
    let laptop = people.device(LAPTOP, &[]).await;
    let bob = people.device(BOB, &[]).await;
    let p = laptop.create("notes", &[]).await;
    let first = laptop.put(&p, "/a", &[], b"1").await;
    bob.take_but(&laptop, |_| false).await;
    let one = [first.pid()];
    let signers = bob.core.signers(&p, [Some(&one[0])]);
    let second = laptop.put(&p, "/a", &[&first], b"2").await;
    bob.take_but(&laptop, |_| false).await;
    let stands = bob.core.standing(&p, &one, &signers).await.unwrap();
    assert_eq!(stands.expect("it is gone").version, second);
}

/// Two devices write a new path at once, and two write over one object with different paths: every
/// device shows the same at the same place, whatever came first.
#[tokio::test(start_paused = true)]
async fn every_device_shows_the_same_at_one_path() {
    let people = People::new().await;
    let laptop = people.device(LAPTOP, &[]).await;
    let phone = people.device(PHONE, &[]).await;
    let p = laptop.create_shared("photos", &[]).await;
    let one = readers(&["/bob"]);
    laptop.access.create_list(&p, one).await.unwrap();
    let base = laptop.seal(&p, Some("/moves"), &[], b"0").await;
    phone.take(&laptop).await;
    laptop.seal(&p, Some("/new"), &[], b"laptop's").await;
    let phones = phone.seal(&p, Some("/new"), &[], b"phone's").await;
    laptop.seal(&p, Some("/here"), &[&base], b"1").await;
    phone.seal(&p, Some("/there"), &[&base], b"2").await;
    let mut shown = Vec::new();
    for order in [[&laptop, &phone], [&phone, &laptop]] {
        let bob = people.device(BOB, &[]).await;
        for from in order {
            bob.take(from).await;
        }
        let found = objects(&bob, &p).await;
        let new: Vec<Name> = (found.iter())
            .filter(|o| o.path == n("/new"))
            .map(|o| o.oid.clone())
            .collect();
        assert_eq!(new.len(), 2);
        let stands = bob.core.together(&p, &new).await.unwrap().unwrap();
        assert_eq!(stands.heads.len(), 2);
        assert_eq!(stands.heads[0], stands.version);
        let channels = channels_of(&bob).await;
        let mut items = all_of(&channels, &p).await;
        shown.push((paths(&found), stands, told(&mut items)));
    }
    assert_eq!(shown[0], shown[1]);
    assert_eq!(shown[0].2.len(), 2, "{:?}", shown[0].2);
    // One of the two is removed: the other stands.
    let gone = phone.seal(&p, Some("/new"), &[&phones], b"").await;
    let bob = people.device(BOB, &[]).await;
    bob.take(&laptop).await;
    bob.take(&phone).await;
    let mut items = all_of(&channels_of(&bob).await, &p).await;
    let got = told(&mut items);
    assert!(got.contains(&"/new holds laptop's".to_string()), "{got:?}");
    assert_eq!(bob.core.value(&p, &gone, false).await.unwrap(), "");
}

/// by1, by2: Bob's value, said again by one of Alice's devices after another of hers was removed
/// from beneath it, is shown as Bob's, short or long, plain or sealed, and a removal too; with
/// any other value it is hers.
#[tokio::test(start_paused = true)]
async fn what_is_said_again_is_shown_as_its_writers() {
    let long = vec![b'x'; 5_000];
    for sealed in [false, true] {
        let people = People::new().await;
        let laptop = people.device(LAPTOP, &[]).await;
        let phone = people.device(PHONE, &[]).await;
        let bob = people.device(BOB, &[]).await;
        let p = match sealed {
            true => laptop.create_shared("notes", &["/bob"]).await,
            false => laptop.create("notes", &["/bob"]).await,
        };
        if sealed {
            let bobs = readers(&["/bob"]);
            laptop.access.create_list(&p, bobs).await.unwrap();
        }
        let put = async |d: &Dev, kind, path: &str, on: &[&VersionName], value: &[u8]| match sealed
        {
            true => d.seal_of(kind, &p, Some(path), on, value).await,
            false => d.put_of(kind, &p, path, on, value).await,
        };
        phone.take(&laptop).await;
        bob.take(&laptop).await;
        let mut all = Vec::new();
        for (path, value, said) in [
            ("/a", &b"his"[..], &b"his"[..]),
            ("/b", &long[..], &long[..]),
            ("/c", b"", b""),
            ("/d", b"his", b"hers"),
            ("/e", &long[..], &long[1..]),
            ("/f", b"his", b""),
            ("/g", b"", b"hers"),
        ] {
            let first = put(&bob, KIND_DATA_MIN, path, &[], b"first").await;
            phone.take(&bob).await;
            let lost = put(&phone, KIND_DATA_MIN, path, &[&first], b"lost").await;
            bob.take(&phone).await;
            let his = put(&bob, KIND_DATA_MIN, path, &[&lost], value).await;
            all.push((path, said, value == said, first, his));
        }
        laptop.take(&bob).await;
        laptop.adopt(&people.context("alice", 2, &[people.key(PHONE)], &[]));
        laptop.refresh().await;
        for (path, said, same, first, his) in &all {
            let again = put(&laptop, KIND_SAID_AGAIN, path, &[his, first], said).await;
            laptop.refresh().await;
            let found = objects(&laptop, &p).await;
            let at = found.into_iter().find(|o| o.path == n(path)).unwrap();
            assert_eq!(at.stands.version, again);
            let shown = (at.stands.by.clone(), at.stands.device.clone());
            let by = at.stands.said_again_by.clone();
            match same {
                true => assert_eq!(
                    (shown, by),
                    ((n("/bob"), n(BOB)), Some(n(LAPTOP))),
                    "{path}"
                ),
                false => assert_eq!((shown, by), ((n("/alice"), n(LAPTOP)), None), "{path}"),
            }
        }
    }
}

/// A stream over the real data core: what is put here is told, what is put elsewhere when it came,
/// and a reader who is let go, or left off the list, is told so.
#[tokio::test(start_paused = true)]
async fn a_stream_follows_the_data_core() {
    for removal in [true, false] {
        let people = People::new().await;
        let laptop = people.device(LAPTOP, &[]).await;
        let bob = people.device(BOB, &[]).await;
        let p = laptop.create_shared("photos", &[]).await;
        let two = readers(&["/bob", "/carol"]);
        laptop.access.create_list(&p, two).await.unwrap();
        let v = laptop.seal(&p, Some("/a"), &[], b"1").await;
        laptop.refresh().await;
        bob.take(&laptop).await;
        let (here, there) = (channels_of(&laptop).await, channels_of(&bob).await);
        let mut mine = all_of(&here, &p).await;
        let mut his = all_of(&there, &p).await;
        assert_eq!(told(&mut mine), ["/a holds 1"]);
        assert_eq!(told(&mut his), ["/a holds 1"]);
        laptop.seal(&p, Some("/a"), &[&v], b"2").await;
        after(3_000).await;
        assert_eq!(told(&mut mine), ["/a holds 2"]);
        bob.take(&laptop).await;
        after(3_000).await;
        assert_eq!(told(&mut his), ["/a holds 2"]);
        if removal {
            let_go(&laptop, &p, "/bob").await;
        } else {
            let one = readers(&["/carol"]);
            laptop.access.change_list(&p, one).await.unwrap();
        }
        bob.take(&laptop).await;
        after(3_000).await;
        assert_eq!(told(&mut his), ["kept ended 129", "over"], "{removal}");
        assert!(told(&mut mine).is_empty());
    }
}

/// A stranger reads what is kept in a collection without a list, and is refused where there is one.
#[tokio::test(start_paused = true)]
async fn anybody_reads_what_is_kept_without_a_list() {
    let people = People::new().await;
    let laptop = people.device(LAPTOP, &[]).await;
    let dave = people.device("/dave/member/phone", &[]).await;
    let plain = laptop.create("notes", &[]).await;
    laptop.put(&plain, "/a", &[], b"for all").await;
    let p = laptop.create_shared("photos", &[]).await;
    let one = readers(&["/bob"]);
    laptop.access.create_list(&p, one).await.unwrap();
    dave.take(&laptop).await;
    let channels = channels_of(&dave).await;
    let mut items = all_of(&channels, &plain).await;
    assert_eq!(told(&mut items), ["/a holds for all"]);
    let refused = channels.at(&p).get(Select::Path(n("/a"))).await;
    assert_eq!(reason(refused), (NextStep::AskOwner, 129));
}

/// An ask names a listener's key and carries a certificate of it that somebody made up. It is kept
/// nowhere, and the listener's own ask is believed afterwards; nor is one like it ever carried by
/// the device it was said to certify.
#[tokio::test(start_paused = true)]
async fn a_forged_certificate_keeps_nobody_out() {
    let people = People::new().await;
    let carols = people.device(CAROL, &[]).await;
    let laptop = people.device(LAPTOP, &[people.key(CAROL)]).await;
    let key = &people.key(CAROL).0;
    let false_one = forged(people.key(CAROL)).await.data_wire().unwrap();
    let ask = async |dev: &Dev| {
        let ask = InterestBuilder::new(n("/alice/admin/laptop/32=chan/x"))
            .app_parameters(b"ask".to_vec())
            .signature_time(clock());
        dev.signer.sign_interest(ask).await.unwrap()
    };
    let hers = ask(&carols).await;
    let held = || laptop.validator.cert_cache().all(key).len();
    let refused = laptop.core.authenticate(&hers, &[false_one]).await;
    assert_eq!(reason(refused), (NextStep::RetryLater, 130));
    assert_eq!(held(), 0, "a stranger's certificate is kept");
    let signer = laptop.core.authenticate(&hers, &carols.core.chain()).await;
    assert_eq!(signer, Ok(people.key(CAROL).who()));

    let hub = people.key("/carol/member/hub");
    let watch = people.device("/carol/member/watch", &[hub]).await;
    let false_one = forged(hub).await;
    assert!(watch.validator.cert_cache().insert_unverified(false_one));
    assert_eq!(watch.core.chain().len(), 1);
}

/// Whoever owns a namespace can certify any number of devices in it. What an ask carries is kept only
/// where the ask is believed by it.
#[tokio::test(start_paused = true)]
async fn an_ask_leaves_no_certificate_that_proves_nothing() {
    let people = People::new().await;
    let carols = people.device(CAROL, &[]).await;
    let laptop = people.device(LAPTOP, &[people.key(CAROL)]).await;
    let root = Key(n("/carol/KEY/0"));
    let mut carried = Vec::new();
    for i in 0..3 {
        let more = Key(n(&format!("/carol/member/more{i}/KEY/1")));
        let cert = more.certified(&root, u64::MAX / 1_000_000).await;
        carried.push(cert.data_wire().unwrap());
    }
    let ask = InterestBuilder::new(n("/alice/admin/laptop/32=chan/x"))
        .app_parameters(b"ask".to_vec())
        .signature_time(clock());
    let ask = carols.signer.sign_interest(ask).await.unwrap();
    let mut bad = ask.to_vec();
    *bad.last_mut().unwrap() ^= 1;
    let cache = laptop.validator.cert_cache();
    let kept = || -> usize {
        let of = |i| cache.all(&n(&format!("/carol/member/more{i}/KEY/1"))).len();
        (0..3).map(of).sum()
    };
    let refused = laptop.core.authenticate(&bad.into(), &carried).await;
    assert!(refused.is_err());
    assert_eq!(kept(), 0, "after an ask that nobody signed");
    carried.extend(carols.core.chain());
    let signer = laptop.core.authenticate(&ask, &carried).await;
    assert_eq!(signer, Ok(people.key(CAROL).who()));
    assert_eq!(kept(), 0, "beside those the ask is believed by");
    assert_eq!(cache.vouched(&people.key(CAROL).0).len(), 1);
}

/// A device carries its certificate and those above it, and who lacks them believes it by them.
#[tokio::test(start_paused = true)]
async fn an_ask_is_believed_by_the_certificates_it_carries() {
    let people = People::new().await;
    let watch = people.device("/carol/member/watch", &[]).await;
    assert_eq!(watch.core.chain().len(), 2, "its own and the hub's");
    let carols = people.device(CAROL, &[]).await;
    let laptop = people.device(LAPTOP, &[people.key(CAROL)]).await;
    let chain = carols.core.chain();
    assert_eq!(chain.len(), 1, "the root's is known");
    let ask = InterestBuilder::new(n("/alice/admin/laptop/32=chan/x"))
        .app_parameters(b"ask".to_vec())
        .signature_time(clock());
    let ask = carols.signer.sign_interest(ask).await.unwrap();
    let unknown = laptop.core.authenticate(&ask, &[]).await;
    assert_eq!(reason(unknown), (NextStep::RetryLater, 130));
    let signer = laptop.core.authenticate(&ask, &chain).await;
    assert_eq!(signer, Ok(people.key(CAROL).who()));
    assert_eq!(carols.core.me(), Ok(people.key(CAROL).who()));
}

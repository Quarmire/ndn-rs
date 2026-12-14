//! The holder's dispatcher (`SHAPES-ATTACH.md` §4.4-§4.8, §5): the judgement of every record
//! before any heap method, the kept and space verbs, a watch as a held `get`, and what a slow or
//! hostile app costs. The limits, the serve proxy, the teardown and the state hub are in
//! `holder_limits_tests.rs`, `holder_serve_tests.rs`, `holder_teardown_tests.rs` and
//! `state_hub_tests.rs`.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use ndn_foundation_types::Name;

use super::auth::{OfferRequest, Right};
use super::error_map::AttachReason;
use super::holder::judge::{Row, row};
use super::holder_kit::{Attached, Bed, PATIENCE, grant_of};
use super::limits::DispatcherLimits;
use super::link::{AttachLink, LostWhy, PAYLOAD_MAX};
use super::r9_wire_tests::r9_goldens;
use super::test_kit::HostileBlob;
use super::wire::{
    self, A_BLOB, A_PATH, Change, Create, Done, Hello, Holder, HolderKind, ItemBody, ItemRecord,
    Join, Kept, KeptIs, NoticeBody, NoticeRecord, Open, Put, R6_RECORDS, Record, Refused, Release,
    Reply, Serve, SpaceIs, SpaceState, SpaceStateBody, Spaces, SpacesAre, Unserve, Unwatch, Value,
    Verified, Verify, Watch, Welcome, WireItem,
};
use crate::chan::items::Items;
use crate::chan::verbs::{GetOptions, Heads, Kind, Live, Select};
use crate::error::NextStep;
use crate::fold::Readers;
use crate::log::Members;
use crate::node::tests::{public, solo, space};
use crate::query::{ProvenAnswer, Reply as AppReply, VerifiedAnswer};
use crate::register::EntryId;
use crate::space::{Heap, MembersChange, PutOptions};
use crate::test_kit::n;
use crate::{QueryId, Timestamp};

// -- Records the cases send ----------------------------------------------------------------------

pub(crate) fn other_space() -> Name {
    n("/alice/32=data/other")
}

pub(crate) fn open(req: u64, space: &Name) -> Record {
    Record::Open(Open {
        req,
        space: space.clone(),
    })
}

pub(crate) fn put(req: u64, space: &Name, path: &str, value: &[u8]) -> Record {
    Record::Put(Put {
        req,
        space: space.clone(),
        path: n(path),
        value: Value::Inline(Bytes::copy_from_slice(value)),
        durable: None,
        merged: None,
        pieces: false,
    })
}

pub(crate) fn put_blob(req: u64, space: &Name, path: &str, len: usize) -> Record {
    Record::Put(Put {
        req,
        space: space.clone(),
        path: n(path),
        value: Value::Blob(len as u64),
        durable: None,
        merged: None,
        pieces: false,
    })
}

pub(crate) fn kept(req: u64, space: &Name, path: &str, all: bool) -> Record {
    Record::Kept(Kept {
        req,
        space: space.clone(),
        path: n(path),
        all,
    })
}

pub(crate) fn watch_all(req: u64, space: &Name) -> Record {
    Record::Watch(Watch {
        req,
        space: space.clone(),
        path: Name::root(),
        below: true,
        heads: Heads::Winner,
        ask: None,
        no_kept: false,
    })
}

pub(crate) fn serve(req: u64, space: &Name, prefix: &str) -> Record {
    Record::Serve(Serve {
        req,
        space: space.clone(),
        prefix: n(prefix),
    })
}

pub(crate) fn change_writers(req: u64, space: &Name, who: &[&str]) -> Record {
    Record::Change(Change {
        req,
        space: space.clone(),
        change: MembersChange {
            add_writers: who.iter().map(|w| n(w)).collect(),
            add_readers: vec![],
            remove: vec![],
        },
    })
}

pub(crate) fn invite(req: u64, space: &Name) -> Record {
    Record::Invite(wire::Invite {
        req,
        space: space.clone(),
        offer: OfferRequest::default(),
    })
}

pub(crate) fn verify(req: u64, space: &Name) -> Record {
    Record::Verify(Verify {
        req,
        space: space.clone(),
        proof: Bytes::from_static(b"not a proof"),
    })
}

pub(crate) fn refused(record: Record) -> Refused {
    match record {
        Record::Refused(r) => r,
        other => panic!("the holder refuses, and says {other:?}"),
    }
}

pub(crate) fn done(record: Record) -> Done {
    match record {
        Record::Done(d) => d,
        other => panic!("the holder says done, and says {other:?}"),
    }
}

/// `n` bytes that are not all alike.
pub(crate) fn octets(n: usize, seed: u8) -> Bytes {
    Bytes::from(
        (0..n)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
            .collect::<Vec<u8>>(),
    )
}

// -- The judgement table ---------------------------------------------------------------------------

fn state_body() -> SpaceStateBody {
    SpaceStateBody {
        members: Members {
            owner: n("/alice"),
            writers: vec![n("/alice")],
            readers: Readers::Anyone,
        },
        members_known: true,
        ready: true,
        holds_epoch_key: true,
        epoch: None,
        owner_device: Ok(()),
        started_unclean: false,
        rolled_back: false,
        rollbacks: 0,
        writer: true,
        right: Right::Read,
    }
}

fn item_of(path: &str) -> WireItem {
    WireItem {
        path: n(path),
        value: Value::Inline(Bytes::from_static(b"v")),
        by: n("/alice"),
        writer: n("/alice/laptop"),
        id: EntryId {
            device: n("/alice/laptop"),
            seq: 1,
            digest: [7; 32],
        },
        winner: true,
        supersedes: vec![],
        heads: 1,
    }
}

/// One record of every type the codec has.
fn one_of_each() -> Vec<Record> {
    let s = space();
    let grant = grant_of("app", &[(s.clone(), Right::Read)], 1);
    let mut records = vec![
        Record::Hello(Hello {
            req: 1,
            app: "app".into(),
            version: 1,
            agent: false,
        }),
        Record::Welcome(Welcome {
            req: 1,
            person: n("/alice"),
            device: n("/alice/laptop"),
            holder: Holder {
                kind: HolderKind::Agent,
                pid: 1,
                grace_ms: 0,
            },
            grant: grant.clone(),
        }),
        Record::Refused(wire::Refused {
            req: 1,
            reason: 5,
            next: NextStep::AskOwner,
            text: None,
            retry_ms: None,
            detail: None,
        }),
        Record::Done(Done {
            req: 1,
            entry: None,
            open: None,
        }),
        Record::GrantChanged(wire::GrantChanged { grant }),
        Record::HolderLeaving,
        Record::Bye,
        put(1, &s, "/a", b"v"),
        kept(1, &s, "/a", false),
        Record::KeptIs(KeptIs {
            req: 1,
            items: vec![item_of("/a")],
            more: false,
        }),
        watch_all(1, &s),
        Record::Item(ItemRecord {
            req: 1,
            item: ItemBody::Kept(item_of("/a")),
        }),
        Record::Notice(NoticeRecord {
            req: 1,
            notice: NoticeBody::CaughtUp,
        }),
        Record::Unwatch(Unwatch { req: 1 }),
        serve(1, &s, "/p"),
        Record::Question(wire::Question {
            req: 1,
            ticket: 1,
            path: n("/p/x"),
            query: Bytes::new(),
            by: n("/bob"),
            writer: n("/bob/phone"),
            id: QueryId(1),
            via: crate::Via::Signed,
            deadline_ms: 100,
        }),
        Record::Reply(Reply {
            req: 1,
            ticket: 1,
            answer: AppReply::Pass,
        }),
        Record::Create(Create { req: 1, sharing: 1 }),
        Record::SpaceIs(SpaceIs {
            req: 1,
            space: s.clone(),
        }),
        invite(1, &s),
        Record::CodeIs(wire::CodeIs {
            req: 1,
            code: "c".into(),
        }),
        Record::Join(Join {
            req: 1,
            code: "c".into(),
        }),
        Record::Spaces(Spaces { req: 1 }),
        Record::SpacesAre(SpacesAre {
            req: 1,
            spaces: vec![],
            more: false,
        }),
        open(1, &s),
        Record::SpaceState(SpaceState {
            space: s.clone(),
            state: state_body(),
        }),
        change_writers(1, &s, &["/bob"]),
        Record::Release(Release { space: s.clone() }),
        Record::Unserve(Unserve { req: 1 }),
        verify(1, &s),
        Record::Verified(Verified {
            req: 1,
            answer: VerifiedAnswer {
                space: s,
                query: QueryId(1),
                asker: n("/bob"),
                asker_device: n("/bob/phone"),
                server_person: n("/alice"),
                server: n("/alice/laptop"),
                path: None,
                query_bytes: None,
                signed_at: Timestamp(1),
                answer: ProvenAnswer::NotServed,
            },
        }),
        Record::PutMany(wire::PutMany {
            req: 1,
            space: space(),
            puts: vec![],
        }),
        Record::KeptEntry(wire::KeptEntry {
            req: 1,
            space: space(),
            path: n("/a"),
            id: crate::wire::EntryRef {
                device: n("/alice/laptop"),
                seq: 1,
                digest: [1; 32],
            },
        }),
        Record::Earlier(wire::Earlier {
            req: 1,
            space: space(),
            path: n("/a"),
            id: crate::wire::EntryRef {
                device: n("/alice/laptop"),
                seq: 1,
                digest: [1; 32],
            },
        }),
        Record::Forget(wire::Forget {
            req: 1,
            space: space(),
            which: crate::space::Forget::Entries(vec![crate::wire::EntryRef {
                device: n("/alice/laptop"),
                seq: 1,
                digest: [1; 32],
            }]),
            allow_last_copy: false,
        }),
        Record::Forgotten(wire::Forgotten {
            req: 1,
            forgotten: crate::space::Forgotten::default(),
        }),
    ];
    // One record of each R9 type, from the codec's own vectors.
    let mut seen = BTreeSet::new();
    for (_, record, _) in r9_goldens() {
        if seen.insert(record.record_type()) {
            records.push(record);
        }
    }
    records
}

#[derive(Debug, PartialEq, Eq)]
enum Expect {
    Needs(Right),
    Free,
    Misdirected,
    Issued(Right),
}

#[test]
fn every_record_type_has_a_row_in_the_judgment_table() {
    let expected = |ty: u64| -> Expect {
        match ty {
            wire::PUT | wire::PUT_MANY | wire::FORGET | wire::SERVE => Expect::Needs(Right::Write),
            wire::KEPT
            | wire::KEPT_ENTRY
            | wire::EARLIER
            | wire::WATCH
            | wire::OPEN
            | wire::VERIFY => Expect::Needs(Right::Read),
            wire::CHANGE | wire::INVITE => Expect::Needs(Right::Own),
            wire::CREATE
            | wire::JOIN
            | wire::SPACES
            | wire::RELEASE
            | wire::UNWATCH
            | wire::UNSERVE
            | wire::REPLY
            | wire::BYE => Expect::Free,
            wire::CHAN_OPEN => Expect::Needs(Right::Write),
            wire::READ_OPEN => Expect::Needs(Right::Read),
            wire::CKPT_SIGN => Expect::Issued(Right::Write),
            wire::CHAN_STATE | wire::CHAN_CLOSE | wire::READ_CLOSE | wire::EVIDENCE => Expect::Free,
            _ => Expect::Misdirected,
        }
    };
    let samples = one_of_each();
    let types: BTreeSet<u64> = samples.iter().map(Record::record_type).collect();
    let mut every: BTreeSet<u64> = R6_RECORDS.iter().copied().collect();
    every.extend(wire::R9_RECORDS);
    every.extend(wire::R6_LATE_RECORDS);
    assert_eq!(
        types, every,
        "the sample has one record of every type of the codec: add the new one here and a row to \
         the table in holder/judge.rs"
    );
    for record in &samples {
        let got = match row(record) {
            Row::Space { needs, .. } => Expect::Needs(needs),
            Row::Free => Expect::Free,
            Row::Misdirected => Expect::Misdirected,
            Row::Issued(needs) => Expect::Issued(needs),
        };
        assert_eq!(
            got,
            expected(record.record_type()),
            "the row of {}",
            record.name()
        );
        if let Row::Space { space, .. } = row(record) {
            let named = if wire::R9_RECORDS.contains(&record.record_type()) {
                n("/s")
            } else {
                self::space()
            };
            assert_eq!(space, &named, "{} judges the space it names", record.name());
        }
    }
}

// -- Grants -------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_grant_cannot_put_serve_or_change() {
    let bed = Bed::new().await;
    bed.rig.auth.set("reader", &[(space(), Right::Read)]);
    let attached = bed.rig.attach("reader");
    let app = &attached.app;
    let s = space();

    let reached = bed.rig.dispatcher.stats().heap_reached;
    for (what, record, reason, says) in [
        ("put", put(app.req(), &s, "/a", b"x"), 5, "may only read"),
        ("serve", serve(app.req(), &s, "/p"), 32, "may only read"),
        (
            "change",
            change_writers(app.req(), &s, &["/bob"]),
            5,
            "does not own",
        ),
        ("invite", invite(app.req(), &s), 5, "does not own"),
    ] {
        let r = refused(app.call(record).await);
        assert_eq!(r.reason, reason, "{what} is refused as the table says");
        assert!(
            r.text.as_deref().unwrap_or_default().contains(says),
            "{what}: {:?} says why ({says})",
            r.text
        );
        assert_ne!(r.next, NextStep::None, "{what} says what to do");
    }
    // A blob put is refused the same way, and the connection goes on.
    let req = app.req();
    app.send_with_blob(put_blob(req, &s, "/b", 200_000), octets(200_000, 1))
        .await;
    let r = refused(app.answer_of(req).await.record);
    assert_eq!(r.reason, 5);

    assert_eq!(
        bed.heap.kept(&n("/a")).await.unwrap(),
        None,
        "nothing was written"
    );
    assert_eq!(bed.heap.kept(&n("/b")).await.unwrap(), None);
    assert_eq!(
        bed.rig
            .spaces
            .invites
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    assert_eq!(bed.rig.dispatcher.stats().heap_reached, reached);
    // What the read grant may do still works.
    let k = app.call(kept(app.req(), &s, "/a", false)).await;
    assert!(matches!(k, Record::KeptIs(KeptIs { ref items, .. }) if items.is_empty()));
}

/// The requests that name a space and need a right on it, by the name the case gives.
fn space_verbs(app: &super::holder_kit::App, s: &Name) -> Vec<(&'static str, Record)> {
    vec![
        ("OPEN", open(app.req(), s)),
        ("KEPT", kept(app.req(), s, "/a", false)),
        ("WATCH", watch_all(app.req(), s)),
        ("VERIFY", verify(app.req(), s)),
        ("PUT", put(app.req(), s, "/a", b"x")),
        ("SERVE", serve(app.req(), s, "/p")),
        ("CHANGE", change_writers(app.req(), s, &["/bob"])),
        ("INVITE", invite(app.req(), s)),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_space_the_grant_does_not_name_is_refused_exactly_like_one_that_does_not_exist() {
    // Holder one has the space `x` and the app is not named in it; holder two has no such space.
    let x = other_space();
    let one = Bed::new().await;
    one.node.create(&x, public()).await.unwrap();
    let two = Bed::new().await;
    for bed in [&one, &two] {
        bed.rig.auth.set("prober", &[(space(), Right::Own)]);
    }
    let (a, b) = (one.rig.attach("prober"), two.rig.attach("prober"));
    let verbs_a = space_verbs(&a.app, &x);
    let verbs_b = space_verbs(&b.app, &x);
    for ((what, first), (_, second)) in verbs_a.into_iter().zip(verbs_b) {
        let (ra, rb) = (a.app.call(first).await, b.app.call(second).await);
        let (ea, eb) = (ra.encode().unwrap(), rb.encode().unwrap());
        assert_eq!(
            ea, eb,
            "{what} on a space the grant does not name answers the same octets whether or not \
             the space exists"
        );
        let r = refused(ra);
        assert!(r.reason == 5 || r.reason == 32, "{what}: {r:?}");
        let text = r.text.unwrap();
        assert!(
            text.contains(&x.to_string()),
            "{what} names the space the app sent: {text}"
        );
        assert!(
            !text.contains("exist"),
            "{what} does not say whether the space exists: {text}"
        );
    }
    for bed in [&one, &two] {
        assert_eq!(
            bed.rig.spaces.calls(),
            0,
            "no heap or node call before the decision"
        );
        assert_eq!(bed.rig.dispatcher.stats().heap_reached, 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_of_the_grant_names_the_right_it_refused() {
    // R16: a read the grant refuses says nothing of writing; a refused write still says write.
    let bed = Bed::new().await;
    bed.rig.auth.set("reader", &[(space(), Right::Read)]);
    let attached = bed.rig.attach("reader");
    let app = &attached.app;
    let x = other_space();
    for (what, record) in [
        ("KEPT", kept(app.req(), &x, "/a", false)),
        ("WATCH", watch_all(app.req(), &x)),
        ("OPEN", open(app.req(), &x)),
    ] {
        let r = refused(app.call(record).await);
        assert_eq!(r.reason, 5, "{what}: {r:?}");
        let text = r.failure().text();
        assert!(!text.contains("write"), "{what} is a read: {text}");
        assert!(text.contains("read"), "{what} names the read: {text}");
    }
    let r = refused(app.call(put(app.req(), &space(), "/a", b"x")).await);
    let text = r.failure().text();
    assert!(
        text.contains("may not write"),
        "a refused put says write: {text}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn asked_is_called_once_per_app_space_and_right() {
    let bed = Bed::new().await;
    bed.rig.auth.set("curious", &[(other_space(), Right::Read)]);
    let attached = bed.rig.attach("curious");
    let app = &attached.app;
    let s = space();
    // A write three times: one `asked(.., Write)`.
    for _ in 0..3 {
        refused(app.call(put(app.req(), &s, "/a", b"x")).await);
    }
    // A read twice: one `asked(.., Read)`; a serve is a write, already asked.
    for _ in 0..2 {
        refused(app.call(open(app.req(), &s)).await);
    }
    refused(app.call(serve(app.req(), &s, "/p")).await);
    // Own is never asked: the person grants it by creating or joining.
    for _ in 0..2 {
        refused(app.call(change_writers(app.req(), &s, &["/bob"])).await);
        refused(app.call(invite(app.req(), &s)).await);
    }
    // The space the grant names, asked for more than it gives.
    let o = other_space();
    for _ in 0..2 {
        refused(app.call(put(app.req(), &o, "/a", b"x")).await);
    }
    let asked = bed.rig.auth.asked_of("curious");
    assert_eq!(
        asked,
        vec![
            (s.clone(), Right::Write),
            (s.clone(), Right::Read),
            (o.clone(), Right::Write)
        ],
        "once per (app, space, right), never for own"
    );
    // Another app asks for itself.
    let other = bed.rig.attach("another");
    refused(other.app.call(put(other.app.req(), &s, "/a", b"x")).await);
    assert_eq!(bed.rig.auth.asked_of("another"), vec![(s, Right::Write)]);
}

// -- Writing and reading ------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attached_put_is_applied_before_done_and_kept_sees_it() {
    let bed = Bed::new().await;
    bed.rig.auth.set("editor", &[(space(), Right::Write)]);
    let attached = bed.rig.attach("editor");
    let app = &attached.app;
    let s = space();

    let id = done(app.call(put(app.req(), &s, "/a", b"one")).await)
        .entry
        .expect("a put says which entry it wrote");
    assert!(
        bed.heap.applied(&id),
        "when DONE reaches the app the entry is applied at the holder"
    );
    let held = bed
        .heap
        .kept(&n("/a"))
        .await
        .unwrap()
        .expect("the value is kept");
    assert_eq!(held.bytes, Bytes::from_static(b"one"));

    let Record::KeptIs(k) = app.call(kept(app.req(), &s, "/a", false)).await else {
        panic!("KEPT is answered with KEPT_IS");
    };
    assert_eq!(k.items.len(), 1);
    assert_eq!(k.items[0].value, Value::Inline(Bytes::from_static(b"one")));
    assert_eq!(k.items[0].id, id);
    assert_eq!(k.items[0].by, n("/alice"));
    assert_eq!(k.items[0].writer, bed.dev.name);
    assert!(!k.more);

    // A removal is a put of nothing: the path has no value after it.
    done(app.call(put(app.req(), &s, "/a", b"")).await);
    let Record::KeptIs(k) = app.call(kept(app.req(), &s, "/a", false)).await else {
        panic!("KEPT_IS");
    };
    assert!(k.items.is_empty(), "a removed path has no kept value");

    // A merge names the heads it merges, and tells what is left open.
    done(app.call(put(app.req(), &s, "/m", b"first")).await);
    let heads: Vec<EntryId> = bed
        .heap
        .kept_all(&n("/m"))
        .await
        .unwrap()
        .into_iter()
        .map(|i| i.id)
        .collect();
    let Record::Put(mut merge) = put(app.req(), &s, "/m", b"merged") else {
        unreachable!()
    };
    merge.merged = Some(heads);
    merge.durable = Some(false);
    let d = done(app.call(Record::Put(merge)).await);
    assert!(d.entry.is_some());
    assert_eq!(d.open, Some(vec![]), "the merge left a single head");

    // KEPT_ALL lists the heads, the winner first.
    let Record::KeptIs(all) = app.call(kept(app.req(), &s, "/m", true)).await else {
        panic!("KEPT_IS");
    };
    assert_eq!(all.items.len(), 1);
    assert!(all.items[0].winner);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn done_for_a_change_comes_after_the_space_state_that_shows_it() {
    let bed = Bed::new().await;
    bed.rig.auth.set("owner", &[(space(), Right::Own)]);
    let attached = bed.rig.attach("owner");
    let app = &attached.app;
    let s = space();

    let req = app.req();
    app.send(open(req, &s)).await;
    let first = app.recv().await;
    let Record::SpaceState(state) = first else {
        panic!("OPEN is answered with SPACE_STATE first, then SPACE_IS: {first:?}");
    };
    assert_eq!(state.space, s);
    assert_eq!(state.state.right, Right::Own);
    assert!(!state.state.members.writers.contains(&n("/bob")));
    assert!(state.state.owner_device.is_ok());
    assert!(matches!(
        app.answer_of(req).await.record,
        Record::SpaceIs(SpaceIs { .. })
    ));

    let req = app.req();
    app.send(change_writers(req, &s, &["/bob"])).await;
    let mut shown = false;
    loop {
        match app.recv().await {
            Record::SpaceState(st) if st.space == s => {
                shown = st.state.members.writers.contains(&n("/bob"));
            }
            Record::Done(d) if d.req == req => {
                assert!(d.entry.is_some());
                break;
            }
            other => panic!("only state pushes and the DONE follow a change: {other:?}"),
        }
    }
    assert!(shown, "the last SPACE_STATE before DONE shows the change");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_put_over_112_kib_crosses_as_a_blob_and_is_stored_in_pieces_with_one_read() {
    use crate::test_kit::Metered;
    let mut dev = solo().await;
    let metered = Arc::new(Metered::new(Arc::clone(&dev.store)));
    dev.store = Arc::clone(&metered) as Arc<dyn ndn_sync::DataStore>;
    let bed = Bed::on(dev, DispatcherLimits::default()).await;
    bed.rig.auth.set("editor", &[(space(), Right::Write)]);
    let attached = bed.rig.attach("editor");
    let app = &attached.app;
    let s = space();

    let value = octets(300 * 1024, 5);
    metered.reset();
    let req = app.req();
    app.send_with_blob(put_blob(req, &s, "/big", value.len()), value.clone())
        .await;
    let d = done(app.answer_of(req).await.record);
    let id = d.entry.expect("an entry");
    assert!(bed.heap.applied(&id));
    assert!(
        metered.octets_read() < 16 * 1024,
        "the holder wrote the value in pieces and did not read it back ({} octets read)",
        metered.octets_read()
    );
    let held = bed.heap.held();
    assert_eq!(
        held.inner.log.lock().blob_heads().len(),
        1,
        "the value is stored as a value in pieces"
    );
    assert_eq!(
        bed.heap.kept(&n("/big")).await.unwrap().unwrap().bytes,
        value,
        "kept reads the same octets back"
    );

    // And it comes back as a blob: the item names it, the link carries it.
    let req = app.req();
    app.send(kept(req, &s, "/big", false)).await;
    let opened = app.answer_of(req).await;
    let Record::KeptIs(k) = opened.record else {
        panic!("KEPT_IS");
    };
    assert_eq!(k.items[0].value, Value::Blob(value.len() as u64));
    assert_eq!(
        opened.blob.expect("the value came as a blob").into_bytes(),
        value
    );
}

/// A way a hostile or broken app breaks the blob rule, as a name and what it sends.
type Case<'a> = (
    &'static str,
    Box<dyn Fn(&Attached) -> futures::future::BoxFuture<'_, ()> + 'a>,
);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_blob_that_is_not_sealed_or_the_wrong_size_closes_the_link() {
    let bed = Bed::new().await;
    bed.rig.auth.set("editor", &[(space(), Right::Write)]);
    let s = space();
    let body = octets(200_000, 3);
    let cases: Vec<Case<'_>> = vec![
        (
            "not sealed",
            Box::new(|a| {
                let rec = put_blob(a.app.req(), &s, "/x", 200_000).encode().unwrap();
                Box::pin(async move {
                    let _ = a
                        .app
                        .link
                        .send_hostile(rec, HostileBlob::Unsealed(octets(200_000, 3)))
                        .await;
                })
            }),
        ),
        (
            "a blob and no record that names one",
            Box::new(|a| {
                let rec = put(a.app.req(), &s, "/x", b"v").encode().unwrap();
                Box::pin(async move {
                    let _ = a
                        .app
                        .link
                        .send_hostile(rec, HostileBlob::Extra(octets(10, 1)))
                        .await;
                })
            }),
        ),
        (
            "a record that names a blob and none came",
            Box::new(|a| {
                let rec = put_blob(a.app.req(), &s, "/x", 200_000).encode().unwrap();
                Box::pin(async move {
                    let _ = a.app.link.send_hostile(rec, HostileBlob::Missing).await;
                })
            }),
        ),
        (
            "over the payload limit",
            Box::new(|a| {
                let rec = put_blob(a.app.req(), &s, "/x", 200_000).encode().unwrap();
                Box::pin(async move {
                    let _ = a.app.link.send_hostile(rec, HostileBlob::Oversize).await;
                })
            }),
        ),
        (
            "the wrong size",
            Box::new(|a| {
                let rec = put_blob(a.app.req(), &s, "/x", 200_000).encode().unwrap();
                let short = body.slice(..199_999);
                Box::pin(async move {
                    let _ = a.app.link.send_with_blob(rec, short).await;
                })
            }),
        ),
    ];
    for (what, send) in cases {
        let mut attached = bed.rig.attach("editor");
        send(&attached).await;
        let lost = attached.lost().await;
        assert!(
            matches!(lost.why, LostWhy::Protocol(_)),
            "{what} closes the link as a protocol fault, and it ended as {lost:?}"
        );
        assert_eq!(
            bed.heap.kept(&n("/x")).await.unwrap(),
            None,
            "{what}: nothing was written"
        );
    }
    assert_eq!(bed.rig.dispatcher.stats().link_lost_protocol, 5);
    assert_eq!(PAYLOAD_MAX, 64 * 1024 * 1024);
    let _ = A_BLOB + A_PATH;
}

// -- A watch is a held get ----------------------------------------------------------------------

/// What a feed shows, in the words the held and the attached side share.
#[derive(Debug, PartialEq, Eq, Clone)]
enum Ev {
    Item {
        path: String,
        value: String,
        removed: bool,
    },
    CaughtUp,
}

#[async_trait]
trait Feed: Send {
    async fn next(&mut self) -> Ev;
}

/// A held `get` of the kept values: it says `CaughtUp` after the `listed` items the listing
/// held, as the attached side's `NOTICE 1` does.
struct HeldFeed {
    items: Items,
    listed: usize,
    given: usize,
}

#[async_trait]
impl Feed for HeldFeed {
    async fn next(&mut self) -> Ev {
        if self.given == self.listed {
            self.items.caught_up().await;
            self.given += 1;
            return Ev::CaughtUp;
        }
        self.given += 1;
        let next = tokio::time::timeout(PATIENCE, self.items.next())
            .await
            .expect("an item in time")
            .expect("the stream goes on")
            .expect("an item, not a notice");
        let Kind::Kept(kept) = &next.kind else {
            panic!("kept values only");
        };
        Ev::Item {
            path: next.path.to_string(),
            value: String::from_utf8_lossy(&next.bytes).into_owned(),
            removed: kept.removed,
        }
    }
}

struct WatchFeed<'a> {
    app: &'a super::holder_kit::App,
    req: u64,
}

#[async_trait]
impl Feed for WatchFeed<'_> {
    async fn next(&mut self) -> Ev {
        match self.app.answer_of(self.req).await.record {
            Record::Item(ItemRecord {
                item: ItemBody::Kept(i),
                ..
            }) => {
                let value = match i.value {
                    Value::Inline(b) => String::from_utf8_lossy(&b).into_owned(),
                    Value::Blob(_) => panic!("small values are inline"),
                };
                Ev::Item {
                    path: i.path.to_string(),
                    // A removal is an empty value on the wire (`removed` is written from it).
                    removed: value.is_empty(),
                    value,
                }
            }
            Record::Notice(NoticeRecord {
                notice: NoticeBody::CaughtUp,
                ..
            }) => Ev::CaughtUp,
            other => panic!("a watch says items and notices: {other:?}"),
        }
    }
}

async fn put_text(heap: &Heap, path: &str, value: &str) {
    heap.put(
        &n(path),
        Bytes::copy_from_slice(value.as_bytes()),
        PutOptions::default(),
    )
    .await
    .unwrap();
}

/// The one body both sides run: what was held, then the changes that alternate.
async fn the_script(heap: &Heap, feed: &mut dyn Feed) -> Vec<Ev> {
    let mut seen = Vec::new();
    for _ in 0..4 {
        seen.push(feed.next().await);
    }
    put_text(heap, "/b", "two!").await;
    seen.push(feed.next().await);
    put_text(heap, "/a", "").await;
    seen.push(feed.next().await);
    put_text(heap, "/d", "four").await;
    seen.push(feed.next().await);
    put_text(heap, "/b", "").await;
    seen.push(feed.next().await);
    seen
}

async fn seed(heap: &Heap) {
    put_text(heap, "/a", "one").await;
    put_text(heap, "/b", "two").await;
    put_text(heap, "/c", "three").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_watch_lists_then_says_caught_up_then_alternates_as_a_held_get_does() {
    // Held: a get of the kept values on a node of its own.
    let held_bed = Bed::new().await;
    seed(&held_bed.heap).await;
    let items = held_bed
        .heap
        .get(
            Select::Prefix(Name::root()),
            GetOptions {
                live: Live::Off,
                ..GetOptions::default()
            },
        )
        .unwrap();
    let mut held = HeldFeed {
        items,
        listed: 3,
        given: 0,
    };
    let held_seen = the_script(&held_bed.heap, &mut held).await;

    // Attached: the same body against a WATCH.
    let bed = Bed::new().await;
    bed.rig.auth.set("viewer", &[(space(), Right::Read)]);
    seed(&bed.heap).await;
    let attached = bed.rig.attach("viewer");
    let req = attached.app.req();
    attached.app.send(watch_all(req, &space())).await;
    let mut feed = WatchFeed {
        app: &attached.app,
        req,
    };
    let attached_seen = the_script(&bed.heap, &mut feed).await;

    assert_eq!(
        attached_seen, held_seen,
        "a watch tells what a held get tells, in the same order"
    );
    assert_eq!(
        attached_seen[3],
        Ev::CaughtUp,
        "after the last listing item"
    );
    assert!(matches!(&attached_seen[4], Ev::Item { path, .. } if path == "/b"));
    assert!(
        matches!(&attached_seen[5], Ev::Item { path, removed: true, .. } if path == "/a")
            || matches!(&attached_seen[5], Ev::Item { path, value, .. } if path == "/a" && value.is_empty())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_watch_the_app_does_not_read_never_grows_the_holder_and_resumes() {
    let limits = DispatcherLimits {
        bulk_queue: 1024 * 1024,
        ..DispatcherLimits::default()
    };
    let bed = Bed::with(limits.clone()).await;
    bed.rig.auth.set("viewer", &[(space(), Right::Read)]);
    let item = 200 * 1024;
    let total = 40;
    for i in 0..total {
        let path = format!("/k{i:02}");
        bed.heap
            .put(&n(&path), octets(item, i as u8), PutOptions::default())
            .await
            .unwrap();
    }
    let attached = bed.rig.attach("viewer");
    let app = &attached.app;
    app.link.stall_recv(true);
    let req = app.req();
    app.send(watch_all(req, &space())).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;

    let stats = bed.rig.dispatcher.stats();
    assert!(
        stats.items_sent < total as u64 - 10,
        "a stream the app does not read pauses: {} of {total} items were pulled",
        stats.items_sent
    );
    assert!(
        stats.bulk_high_water <= limits.bulk_queue as u64 + item as u64 + 4096,
        "the bulk queue stays within its bound and one item: {} octets",
        stats.bulk_high_water
    );

    // The app reads again: everything arrives, in path order, then the notice.
    app.link.stall_recv(false);
    let mut paths = Vec::new();
    let mut caught_up_after = None;
    while caught_up_after.is_none() {
        match app.answer_of(req).await {
            wire::Opened {
                record:
                    Record::Item(ItemRecord {
                        item: ItemBody::Kept(i),
                        ..
                    }),
                blob,
            } => {
                let bytes = match i.value {
                    Value::Blob(len) => {
                        let b = blob.expect("a large value comes as a blob").into_bytes();
                        assert_eq!(b.len() as u64, len);
                        b
                    }
                    Value::Inline(b) => b,
                };
                assert_eq!(bytes.len(), item);
                paths.push(i.path.to_string());
            }
            wire::Opened {
                record:
                    Record::Notice(NoticeRecord {
                        notice: NoticeBody::CaughtUp,
                        ..
                    }),
                ..
            } => caught_up_after = Some(paths.len()),
            other => panic!("a watch says items and notices: {other:?}"),
        }
    }
    assert_eq!(caught_up_after, Some(total));
    let mut sorted = paths.clone();
    sorted.sort();
    assert_eq!(paths, sorted, "in path order");
}

// -- A stopped app --------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn a_stopped_app_with_output_pending_is_closed_in_10_seconds() {
    let bed = Bed::new().await;
    bed.rig.auth.set("frozen", &[(space(), Right::Read)]);
    let mut attached = bed.rig.attach("frozen");
    // The app stops reading, and asks for more than the ring holds.
    attached.app.link.stall_recv(true);
    let started = tokio::time::Instant::now();
    for _ in 0..40 {
        attached
            .app
            .send(Record::Spaces(Spaces {
                req: attached.app.req(),
            }))
            .await;
    }
    tokio::time::advance(Duration::from_secs(9)).await;
    tokio::task::yield_now().await;
    assert!(
        !attached.finished(),
        "9 seconds of no progress is not yet the stall bound"
    );
    tokio::time::advance(Duration::from_millis(1500)).await;
    let lost = attached.lost().await;
    assert_eq!(
        lost.why,
        LostWhy::Silent,
        "a stopped app is closed as silent"
    );
    assert!(started.elapsed() >= Duration::from_secs(10));
    assert_eq!(bed.rig.dispatcher.stats().link_lost_silent, 1);
}

// -- Judged before any heap method --------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_record_of_an_unjudged_connection_reaches_a_heap_method() {
    let bed = Bed::new().await;
    // The app has a grant for another space only.
    bed.rig.auth.set("nobody", &[(other_space(), Right::Read)]);
    let attached = bed.rig.attach("nobody");
    let app = &attached.app;
    let s = space();
    let reads = bed
        .rig
        .auth
        .grant_reads
        .load(std::sync::atomic::Ordering::SeqCst);
    let mut sent = 0;
    for (_, record) in space_verbs(app, &s) {
        refused(app.call(record).await);
        sent += 1;
    }
    // Records no app may send, and ones that are free but touch no space.
    for record in [
        Record::Hello(Hello {
            req: app.req(),
            app: "nobody".into(),
            version: 1,
            agent: false,
        }),
        Record::Done(Done {
            req: app.req(),
            entry: None,
            open: None,
        }),
    ] {
        refused(app.call(record).await);
        sent += 1;
    }
    app.send(Record::Release(Release { space: s.clone() }))
        .await;
    app.send(Record::Unwatch(Unwatch { req: 999 })).await;
    app.send(Record::Unserve(Unserve { req: 998 })).await;
    sent += 3;
    let Record::SpacesAre(list) = app.call(Record::Spaces(Spaces { req: app.req() })).await else {
        panic!("SPACES_ARE");
    };
    sent += 1;
    assert!(
        list.spaces.is_empty(),
        "only the spaces the grant names that are open: none"
    );
    let stats = bed.rig.dispatcher.stats();
    assert_eq!(
        stats.heap_reached, 0,
        "no judged-out record reached a heap method"
    );
    // `SPACES` lists the grant's spaces that are open at the holder: it asks the node for the one
    // space the grant names, and for nothing else.
    assert_eq!(
        bed.rig
            .spaces
            .creates
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    assert_eq!(
        bed.rig
            .spaces
            .joins
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    assert_eq!(
        bed.rig
            .spaces
            .invites
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    assert!(
        bed.rig
            .auth
            .grant_reads
            .load(std::sync::atomic::Ordering::SeqCst)
            - reads
            >= sent,
        "the grant is read for every record"
    );

    // The probe is wired: a granted request does reach the heap.
    bed.rig.auth.set(
        "nobody",
        &[(space(), Right::Own), (other_space(), Right::Read)],
    );
    let k = app.call(kept(app.req(), &s, "/a", false)).await;
    assert!(matches!(k, Record::KeptIs(_)));
    assert!(bed.rig.dispatcher.stats().heap_reached >= 1);
    assert!(bed.rig.spaces.calls() >= 1);
}

// -- The space verbs ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_join_invite_and_spaces_go_through_the_holders_spaces_and_own() {
    let bed = Bed::new().await;
    bed.rig.auth.set("maker", &[]);
    let attached = bed.rig.attach("maker");
    let app = &attached.app;

    let req = app.req();
    app.send(Record::Create(Create { req, sharing: 3 })).await;
    let mut first = app.recv().await;
    while matches!(first, Record::GrantChanged(_)) {
        // `own` changed the app's grant: it is told before the state.
        first = app.recv().await;
    }
    let Record::SpaceState(state) = first else {
        panic!("CREATE says SPACE_STATE, then SPACE_IS: {first:?}");
    };
    assert_eq!(state.state.right, Right::Own, "the app owns what it made");
    let Record::SpaceIs(made) = app.answer_of(req).await.record else {
        panic!("SPACE_IS");
    };
    assert_eq!(made.space, state.space);
    assert_eq!(
        bed.rig.auth.owned.lock().as_slice(),
        &[("maker".to_owned(), made.space.clone())]
    );

    // The app now owns it: invite works, and JOIN of that code on another app opens it.
    let Record::CodeIs(code) = app.call(invite(app.req(), &made.space)).await else {
        panic!("CODE_IS");
    };
    let joiner = bed.rig.attach("joiner");
    bed.rig.auth.set("joiner", &[]);
    let req = joiner.app.req();
    joiner
        .app
        .send(Record::Join(Join {
            req,
            code: code.code.clone(),
        }))
        .await;
    // `own` moved the joiner's grant: it is told, and then the state.
    let mut first = joiner.app.recv().await;
    while matches!(first, Record::GrantChanged(_)) {
        first = joiner.app.recv().await;
    }
    assert!(matches!(first, Record::SpaceState(_)), "{first:?}");
    assert!(matches!(
        joiner.app.answer_of(req).await.record,
        Record::SpaceIs(SpaceIs { .. })
    ));

    // SPACES lists what the grant names that is open.
    let Record::SpacesAre(list) = app.call(Record::Spaces(Spaces { req: app.req() })).await else {
        panic!("SPACES_ARE");
    };
    assert_eq!(list.spaces, vec![made.space.clone()]);

    // A failed own after the space was made says what happened.
    *bed.rig.auth.own_fails.lock() = Some(super::auth::AuthError::TooMany { limit: 1 });
    let r = refused(
        app.call(Record::Create(Create {
            req: app.req(),
            sharing: 2,
        }))
        .await,
    );
    assert_eq!(r.reason, AttachReason::TooMany.number());
    let text = r.text.unwrap();
    assert!(text.contains("made"), "it says the space was made: {text}");
    assert_eq!(r.next, NextStep::AskOwner);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bye_ends_the_connection_as_a_normal_close() {
    let bed = Bed::new().await;
    bed.rig.auth.set("polite", &[(space(), Right::Read)]);
    let mut attached = bed.rig.attach("polite");
    attached.app.send(Record::Bye).await;
    let lost = attached.lost().await;
    assert_eq!(lost.why, LostWhy::Closed);
    assert_eq!(bed.rig.dispatcher.stats().link_lost_closed, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_watch_the_held_get_refuses_starts_nothing_and_gives_its_slot_back() {
    let bed = Bed::new().await;
    bed.rig.auth.set("viewer", &[(space(), Right::Read)]);
    let attached = bed.rig.attach("viewer");
    let app = &attached.app;
    // `no_kept` with no `ask` asks for nothing: the held get says so, and nothing is started.
    let r = refused(
        app.call(Record::Watch(Watch {
            req: app.req(),
            space: space(),
            path: Name::root(),
            below: true,
            heads: Heads::Winner,
            ask: None,
            no_kept: true,
        }))
        .await,
    );
    assert_eq!(r.reason, 9, "HeapError::BadRequest");
    assert_eq!(r.next, NextStep::FixRequest);
    assert_eq!(bed.rig.dispatcher.stats().watches, 0);
    // The same request id is free again, and a watch that is allowed runs.
    let req = app.req();
    app.send(watch_all(req, &space())).await;
    assert!(matches!(
        app.answer_of(req).await.record,
        Record::Notice(NoticeRecord {
            notice: NoticeBody::CaughtUp,
            ..
        })
    ));
    assert_eq!(bed.rig.dispatcher.stats().watches, 1);
}

/// R34: a join refused for good by the introduction crosses as what it is: the code was used, and
/// only its giver can mend that (`AskOwner`), not "this device may not make a space".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_join_with_a_used_code_is_refused_as_used_with_ask_owner() {
    let bed = Bed::new().await;
    bed.rig.auth.set("maker", &[(space(), Right::Own)]);
    let maker = bed.rig.attach("maker");
    let Record::CodeIs(code) = maker.app.call(invite(maker.app.req(), &space())).await else {
        panic!("CODE_IS");
    };
    let join = |app: &super::holder_kit::App| {
        Record::Join(Join {
            req: app.req(),
            code: code.code.clone(),
        })
    };
    bed.rig.auth.set("first", &[]);
    let first = bed.rig.attach("first");
    let req = first.app.req();
    first
        .app
        .send(Record::Join(Join {
            req,
            code: code.code.clone(),
        }))
        .await;
    assert!(matches!(
        first.app.answer_of(req).await.record,
        Record::SpaceIs(_)
    ));

    bed.rig.auth.set("second", &[]);
    let second = bed.rig.attach("second");
    let r = refused(second.app.call(join(&second.app)).await);
    assert_eq!(r.next, NextStep::AskOwner);
    assert_eq!(r.reason, 12, "HeapError::Introduction");
    let failure = r.failure();
    assert!(
        matches!(
            &failure,
            super::error_map::Failure::Heap(crate::HeapError::Introduction {
                code: crate::IntroRefused::Used,
                ..
            })
        ),
        "the refusal names Used, not NotAllowed/Make: {failure:?}"
    );
    assert_eq!(failure.next(), NextStep::AskOwner);
    assert!(failure.text().contains("used"), "{}", failure.text());
}

// -- Rights on name prefixes (R36) ---------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_prefix_grant_opens_a_space_made_on_another_device_of_the_person() {
    use super::holder_kit::Rig as HolderRig;
    use crate::chan::rx_tests::{handle, rig_of};
    use crate::node::tests::world;
    let rig = rig_of(world(&["/alice/laptop", "/alice/phone"]).await).await;
    let fresh = n("/alice/32=data/fresh");
    rig.nodes[0]
        .create(&fresh, public())
        .await
        .expect("the laptop makes the space");
    let phone = HolderRig::over(handle(&rig.nodes[1]), None, DispatcherLimits::default());
    phone
        .auth
        .set_prefixes("notes", &[(n("/alice"), Right::Write)], &[]);
    let attached = phone.attach("notes");
    let app = &attached.app;
    if let Record::Refused(r) = app.call(open(app.req(), &fresh)).await {
        panic!(
            "a space under the grant's prefix opens by name: {}",
            r.failure().text()
        );
    }
    let elsewhere = n("/bob/32=data/fresh");
    let r = refused(app.call(open(app.req(), &elsewhere)).await);
    assert_eq!(
        r.reason, 5,
        "a space outside the prefix is not allowed: {r:?}"
    );
    let Record::SpacesAre(listed) = app.call(Record::Spaces(Spaces { req: app.req() })).await
    else {
        panic!("SPACES is answered with SPACES_ARE");
    };
    assert_eq!(
        listed.spaces,
        vec![fresh],
        "SPACES lists the open space the prefix reaches"
    );
}

/// An `OPEN` that makes the holder hold a space it does not, on the strength of a prefix alone,
/// writes the space's records and joins its sync group: it is charged as a `JOIN` is
/// (`create_rate`), so an app cannot make the holder hold names without bound. A space the
/// holder holds, or one the grant names exactly, is not charged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_by_prefix_of_a_space_not_held_here_is_charged_as_a_join() {
    let mut limits = DispatcherLimits::default();
    limits.create_rate = super::limits::Rate {
        per_second: 1,
        burst: 1,
    };
    let bed = Bed::with(limits).await;
    bed.rig
        .auth
        .set_prefixes("notes", &[(n("/alice"), Right::Read)], &[]);
    let attached = bed.rig.attach("notes");
    let app = &attached.app;
    for _ in 0..3 {
        let held = app.call(open(app.req(), &space())).await;
        assert!(!matches!(held, Record::Refused(_)), "{held:?}");
    }
    let first = app.call(open(app.req(), &n("/alice/32=data/r1"))).await;
    assert!(!matches!(first, Record::Refused(_)), "{first:?}");
    let r = refused(app.call(open(app.req(), &n("/alice/32=data/r2"))).await);
    assert!(
        r.failure().text().contains("makes or joins"),
        "{}",
        r.failure().text()
    );
}

#[test]
fn a_prefix_grant_reaches_whole_components_of_the_owner_namespace_only() {
    let grant = |spaces: &[(Name, Right)], prefixes: &[(Name, Right)]| super::auth::AppGrant {
        prefixes: prefixes.to_vec(),
        ..grant_of("app", spaces, 1)
    };
    let alice = grant(&[], &[(n("/alice"), Right::Write)]);
    for (space, has) in [
        ("/alice/32=data/x", Some(Right::Write)),
        ("/alice/32=data/x/y", Some(Right::Write)),
        ("/alicex/32=data/x", None),
        ("/alice/work/32=data/x", None),
        ("/bob/32=data/x", None),
        ("/bob/32=data/alice", None),
        ("/alice", None),
        ("/alice/notaspace", None),
    ] {
        assert_eq!(alice.right(&n(space)), has, "/alice reaching {space}");
    }
    let one = grant(&[], &[(n("/alice/32=data/x"), Right::Read)]);
    for (space, has) in [
        ("/alice/32=data/x", Some(Right::Read)),
        ("/alice/32=data/x/y", Some(Right::Read)),
        ("/alice/32=data/xy", None),
        ("/alice/32=data/y", None),
    ] {
        assert_eq!(
            one.right(&n(space)),
            has,
            "/alice/32=data/x reaching {space}"
        );
    }
    // A prefix shorter than the owner namespace reaches nothing: not the root, nor `/a` of
    // `/a/b/32=data/x`.
    let short = grant(&[], &[(Name::root(), Right::Own), (n("/a"), Right::Own)]);
    assert_eq!(short.right(&n("/alice/32=data/x")), None);
    assert_eq!(short.right(&n("/a/b/32=data/x")), None);
    // An exact space is no prefix; the strongest of what reaches a space is its right.
    let both = grant(
        &[(n("/alice/32=data/a"), Right::Own)],
        &[(n("/alice"), Right::Read)],
    );
    assert_eq!(both.right(&n("/alice/32=data/a")), Some(Right::Own));
    assert_eq!(both.right(&n("/alice/32=data/a/b")), Some(Right::Read));
    let exact = grant(&[(n("/alice/32=data/a"), Right::Write)], &[]);
    assert_eq!(exact.right(&n("/alice/32=data/a/b")), None);
}

#[test]
fn a_refusal_of_the_grant_asks_to_allow_the_app_in_the_space_and_names_no_panel() {
    use super::auth::refusal_words;
    let s = space();
    for has in [None, Some(Right::Read), Some(Right::Write)] {
        for needs in [Right::Read, Right::Write, Right::Own] {
            let words = refusal_words("ed", &s, has, needs);
            assert!(!words.contains("panel"), "{words}");
            assert!(words.contains("ask the person to"), "{words}");
        }
    }
    let words = refusal_words("ed", &s, None, Right::Read);
    assert!(
        words.contains("ask the person to allow this app in the space"),
        "{words}"
    );
}

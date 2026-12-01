//! R9's reading half at the holder (SHAPES-RING §6.6, SHAPES-ATTACH §4.4.1): `READ_OPEN`,
//! `READ_OPENED`, `READ_REKEY`, `READ_END`, `READ_CLOSE`, `EVIDENCE`, over a real node with the
//! in-memory ring host and fake apps that speak the records. A remote sender is a real node: the
//! holder asks it through the node's own ask code, holds the session and makes the relay ring.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use ndn_foundation_types::Name;
use ndn_security::Ed25519PublicKey;
use ndn_transport::{FaceId, SideClass, SideKind};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use super::auth::Right;
use super::error_map::{AttachReason, EndReason};
use super::holder_delegate_tests::{limits, request};
use super::holder_kit::{App, Attached, Rig as HolderRig, eventually};
use super::holder_tests::refused;
use super::link::{AttachLink, LinkLost};
use super::wire::{
    ChanClose, ChanOpen, ChanOpened, ChanState, Evidence, ReadClose, ReadEnd, ReadOpen, ReadOpened,
    Record, Secret,
};
use crate::chan::aead::FrameCipher;
use crate::chan::carrier::{CarrierHost, RingItem, RingOffered, RingRefused};
use crate::chan::checkpoint;
use crate::chan::evidence::{ChannelEvidence, EvidenceKind};
use crate::chan::frame::{Header, open, seal};
use crate::chan::key::ChannelKey;
use crate::chan::limits::MESSAGE_DEFAULT;
use crate::chan::message::{MessageWriter, OutMessage};
use crate::chan::ring::frame_hash;
use crate::chan::ring_kit::Host;
use crate::chan::rx::{Delivery, Dropped};
use crate::chan::rx_tests::{Rig as RxRig, handle, rig_of, shared};
use crate::chan::verbs::{GetNotice, GetOptions, Modes, Select, StateNotices, Trust};
use crate::chan::wire::{Bind, ChannelMode, RingOwner, Window, carrier};
use crate::error::{NextStep, Timestamp};
use crate::node::Node;
use crate::node::tests::{boot, cfg, solo, space, state_feed, world};
use crate::rt::Instant;
use crate::test_kit::n;
use crate::wire::ring_name;

// -- The apps ---------------------------------------------------------------------------------------

/// What the tests hold of a holder: its rig (the dispatcher, the grants) and its ring host.
#[derive(Clone, Copy)]
pub(super) struct Site<'a> {
    pub(super) rig: &'a HolderRig,
    pub(super) host: &'a Arc<Host>,
}

/// An app that wrote a channel (`CHAN_OPEN`) and answers the holder's `CHAN_STATE_ASK` with a
/// state of its own; what else the holder says to it waits in `inbox`.
pub(super) struct Author {
    pub(super) app: Arc<App>,
    pub(super) opened: ChanOpened,
    pub(super) offered: RingOffered,
    pub(super) ring: Name,
    inbox: tokio::sync::Mutex<mpsc::UnboundedReceiver<Record>>,
    states: Arc<AtomicU64>,
    pump: JoinHandle<()>,
    run: Option<JoinHandle<LinkLost>>,
}

impl Drop for Author {
    fn drop(&mut self) {
        self.pump.abort();
    }
}

/// What every author answers: next sequence 5, one name bound.
fn author_state(mode: ChannelMode) -> (u64, Vec<Bind>, Option<Window>) {
    (
        5,
        vec![Bind {
            id: 1,
            name: n("/a"),
        }],
        (mode == ChannelMode::Window).then_some(Window {
            messages: 256,
            bytes: 1 << 20,
            ms: 10_000,
        }),
    )
}

impl Site<'_> {
    pub(super) async fn author(&self, name: &str, ring: &str, mode: ChannelMode) -> Author {
        // (the grants of every app are set up front, `grant_all`: a later change of the table
        // moves every connection to a new generation and tells it)
        let Attached { app, run } = self.rig.attach(name);
        let ring_name = n(ring);
        let offered = CarrierHost::offer_ring(self.host, &ring_name, 0, 1200)
            .await
            .expect("the host offers");
        let record = app
            .call(Record::ChanOpen(ChanOpen {
                req: app.req(),
                space: space(),
                mode,
                ring_name: ring_name.clone(),
                ring_secret: Secret(offered.secret),
                relay_secret: Secret(offered.relay_secret),
                frame_max: 1200,
            }))
            .await;
        let Record::ChanOpened(opened) = record else {
            panic!("CHAN_OPEN is answered with CHAN_OPENED: {record:?}");
        };
        let app = Arc::new(app);
        let states = Arc::new(AtomicU64::new(0));
        let (tx, rx) = mpsc::unbounded_channel();
        let pump = {
            let (app, states) = (Arc::clone(&app), Arc::clone(&states));
            tokio::spawn(async move {
                while let Ok(received) = app.link.recv().await {
                    let Ok(Some(opened)) = super::wire::open(received) else {
                        continue;
                    };
                    match opened.record {
                        Record::ChanStateAsk(ask) => {
                            states.fetch_add(1, Ordering::SeqCst);
                            let (seq, table, window) = author_state(mode);
                            app.send(Record::ChanState(ChanState {
                                req: ask.req,
                                id: ask.id,
                                seq,
                                table,
                                window,
                            }))
                            .await;
                        }
                        other => {
                            let _ = tx.send(other);
                        }
                    }
                }
            })
        };
        Author {
            app,
            opened,
            offered,
            ring: ring_name,
            inbox: tokio::sync::Mutex::new(rx),
            states,
            pump,
            run,
        }
    }

    fn reader(&self, name: &str) -> Attached {
        let _ = name;
        self.rig.attach(name)
    }
}

impl Author {
    /// The next record the holder sent that was no state question.
    async fn next(&self) -> Record {
        tokio::time::timeout(Duration::from_secs(20), self.inbox.lock().await.recv())
            .await
            .expect("the holder says something in time")
            .expect("the link is up")
    }

    /// What the holder sent in the next 150 ms.
    async fn drain(&self) -> Vec<Record> {
        tokio::time::sleep(Duration::from_millis(150)).await;
        let mut inbox = self.inbox.lock().await;
        let mut out = Vec::new();
        while let Ok(record) = inbox.try_recv() {
            out.push(record);
        }
        out
    }
}

fn read_open(app: &App, sender: Option<&Name>, modes: Modes) -> Record {
    Record::ReadOpen(ReadOpen {
        req: app.req(),
        space: space(),
        sender: sender.cloned(),
        modes,
        prefix: Name::root(),
        trust: Trust::Prompt,
        slot: None,
    })
}

fn req_of(record: &Record) -> u64 {
    record.req().expect("a READ_OPEN names its request")
}

async fn opened_of(app: &App) -> ReadOpened {
    match app.recv().await {
        Record::ReadOpened(o) => o,
        other => panic!("READ_OPENED expected: {other:?}"),
    }
}

async fn end_of(app: &App) -> ReadEnd {
    match app.recv().await {
        Record::ReadEnd(e) => e,
        other => panic!("READ_END expected: {other:?}"),
    }
}

/// The ids of the sessions the holder tells `app` in the next 100 ms.
async fn told_ids(app: &App) -> Vec<u64> {
    app.pending()
        .await
        .into_iter()
        .map(|o| match o.record {
            Record::ReadOpened(r) => r.id,
            other => panic!("nothing but READ_OPENED was expected: {other:?}"),
        })
        .collect()
}

fn latest() -> Modes {
    Modes::only(ChannelMode::Latest)
}

/// The holder's own device, as a read names it.
fn this_device(node: &Node) -> Name {
    node.name().clone()
}

// -- A holder with a remote sender -------------------------------------------------------------

/// Bob is the holder (a writer of the space, with the in-memory ring host), alice the remote
/// sender and owner of the space; the apps are bob's.
pub(super) struct Remote {
    pub(super) rig: RxRig,
    _owner: crate::space::Heap,
    pub(super) holder: HolderRig,
    pub(super) host: Arc<Host>,
}

pub(super) async fn remote(devices: &[&str]) -> Remote {
    let rig = rig_of(world(devices).await).await;
    let owner = shared(&rig).await;
    let host = Host::new();
    let bob = handle(&rig.nodes[1]);
    bob.attach_ring_host(Arc::new(Arc::clone(&host)));
    let holder = HolderRig::over(bob, None, limits());
    grant_all(&holder);
    Remote {
        rig,
        _owner: owner,
        holder,
        host,
    }
}

pub(super) async fn remote2() -> Remote {
    remote(&["/alice/laptop", "/bob/phone"]).await
}

impl Remote {
    pub(super) fn alice(&self) -> &Node {
        &self.rig.nodes[0]
    }

    pub(super) fn bob(&self) -> &Node {
        &self.rig.nodes[1]
    }

    pub(super) fn site(&self) -> Site<'_> {
        Site {
            rig: &self.holder,
            host: &self.host,
        }
    }

    /// Alice has a channel of `mode` (her own node's, slot 0), as her first emission makes it.
    pub(super) fn alice_sends(&self, mode: ChannelMode) {
        open_own_channel(self.alice(), mode);
    }
}

/// `node` has a channel of `mode` in author slot 0, as its first emission makes it.
pub(super) fn open_own_channel(node: &Node, mode: ChannelMode) {
    let held = node.inner.space_of(&space()).unwrap();
    let (audience, version) = {
        let log = held.log.lock();
        (
            log.fold.in_force(),
            log.fold.version().load(Ordering::SeqCst),
        )
    };
    node.inner
        .chan
        .channels
        .open(
            &space(),
            mode,
            audience,
            (node.inner.judge.generation(), version),
            Instant::now(),
        )
        .expect("the node opens its channel");
}

/// The grants of the apps the tests name: set before any app attaches, so that no later change of
/// the table tells a connection `GRANT_CHANGED` in the middle of a case.
pub(super) fn grant_all(rig: &HolderRig) {
    for app in ["a1", "a2"] {
        rig.auth.set(app, &[(space(), Right::Write)]);
    }
    for app in ["reader", "r1", "r2"] {
        rig.auth.set(app, &[(space(), Right::Read)]);
    }
}

/// A solo holder with a ring host, and the host.
async fn solo_site() -> super::holder_delegate_tests::Ringed {
    let t = super::holder_delegate_tests::ringed(limits()).await;
    grant_all(&t.bed.rig);
    t
}

fn site_of(t: &super::holder_delegate_tests::Ringed) -> Site<'_> {
    Site {
        rig: &t.bed.rig,
        host: &t.host,
    }
}

// -- The tests ---------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_listener_read_open_without_a_sender_pushes_read_opened_for_every_session_and_a_new_sibling_slot()
 {
    let t = remote2().await;
    let (alice, bob, s) = (t.alice(), t.bob(), t.site());
    let a1 = s.author("a1", "/ring/a1", ChannelMode::Latest).await;
    let reader = s.reader("reader");
    let listener = read_open(&reader.app, None, latest());
    let req = req_of(&listener);
    reader.app.send(listener).await;

    // A live sibling slot is told at once, from the holder's own table: the app's origin ring.
    let first = tokio::time::timeout(Duration::from_secs(5), opened_of(&reader.app))
        .await
        .expect("a sibling slot is told with no announce");
    assert_eq!(first.req, req, "pushed under the listener's request id");
    assert_eq!((first.id, first.slot), (a1.opened.id, a1.opened.slot));
    assert_eq!(first.sender, *bob.name());
    assert_eq!(first.ring.owner, RingOwner::Origin);
    assert_eq!(first.ring.name, a1.ring);
    assert_eq!(first.ring.secret.0, a1.offered.secret);
    assert_eq!(a1.states.load(Ordering::SeqCst), 1, "one CHAN_STATE_ASK");

    // A session its node installs (an announce makes the holder ask): told, with a relay ring.
    t.alice_sends(ChannelMode::Latest);
    alice.inner.chan_announce(&space()).await;
    let remote = opened_of(&reader.app).await;
    assert_eq!(remote.req, req);
    assert_eq!(remote.sender, *alice.name());
    assert_eq!(remote.ring.owner, RingOwner::Relay);
    assert_eq!(
        remote.ring.name,
        ring_name(alice.name(), remote.id, &remote.ring.tag)
    );
    assert_eq!(t.host.relay_ring_calls.load(Ordering::SeqCst), 1);

    // A new sibling slot is pushed at once, with the live slots it joins.
    let a2 = s.author("a2", "/ring/a2", ChannelMode::Latest).await;
    let pushed = tokio::time::timeout(Duration::from_secs(5), opened_of(&reader.app))
        .await
        .expect("a new slot is pushed at once");
    assert_eq!((pushed.id, pushed.slot), (a2.opened.id, a2.opened.slot));
    assert_eq!(pushed.slots, vec![1, 2]);
    assert_eq!(pushed.req, req);
    assert_eq!(told_ids(&reader.app).await, Vec::<u64>::new());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_the_node_holds_already_is_told_when_the_listener_opens() {
    let t = remote2().await;
    let (alice, bob) = (t.alice(), t.bob());
    t.alice_sends(ChannelMode::Latest);
    let held = bob
        .ask_channel_in(&space(), alice.name(), ChannelMode::Latest)
        .await
        .expect("alice answers");
    let reader = t.site().reader("reader");
    reader
        .app
        .send(read_open(&reader.app, None, latest()))
        .await;
    let told = opened_of(&reader.app).await;
    assert_eq!(told.id, held.channel);
    assert_eq!(told.ring.owner, RingOwner::Relay);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn read_close_releases_the_listener_and_its_relay_ring() {
    let t = remote2().await;
    let (alice, bob) = (t.alice(), t.bob());
    let reader = t.site().reader("reader");
    let listener = read_open(&reader.app, None, latest());
    let req = req_of(&listener);
    reader.app.send(listener).await;
    eventually("bob listens", || bob.inner.chan.is_listening(&space())).await;

    t.alice_sends(ChannelMode::Latest);
    alice.inner.chan_announce(&space()).await;
    let told = opened_of(&reader.app).await;
    assert_eq!(t.host.relay_ring_calls.load(Ordering::SeqCst), 1);
    assert!(bob.inner.chan.sessions.get(told.id).is_some());
    assert!(bob.inner.chan_kept(&space(), ChannelMode::Latest));

    reader.app.send(Record::ReadClose(ReadClose { req })).await;
    eventually("the relay ring is closed", || {
        t.host.relay_rings_closed.load(Ordering::SeqCst) == 1
    })
    .await;
    eventually("the session is let go and the listener released", || {
        bob.inner.chan.sessions.get(told.id).is_none()
            && !bob.inner.chan.is_listening(&space())
            && !bob.inner.chan_kept(&space(), ChannelMode::Latest)
    })
    .await;
    assert_eq!(t.holder.dispatcher.stats().reads, 0);
    assert_eq!(
        told_ids(&reader.app).await,
        Vec::<u64>::new(),
        "no READ_END after a READ_CLOSE"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_slot_is_pushed_to_a_sibling_at_once_and_an_ended_one_is_told() {
    let t = solo_site().await;
    let s = site_of(&t);
    let reader = s.reader("reader");
    let listener = read_open(&reader.app, None, latest());
    let req = req_of(&listener);
    reader.app.send(listener).await;
    assert_eq!(
        told_ids(&reader.app).await,
        Vec::<u64>::new(),
        "nothing to tell yet"
    );

    let a1 = s.author("a1", "/ring/a1", ChannelMode::Latest).await;
    let told = tokio::time::timeout(Duration::from_secs(2), opened_of(&reader.app))
        .await
        .expect("pushed at once");
    assert_eq!((told.id, told.slot, told.req), (a1.opened.id, 1, req));
    // The state is what the author answered: its own sequence and the names it bound.
    let (seq, table, window) = author_state(ChannelMode::Latest);
    assert_eq!(
        (told.seq, told.table.clone(), told.window),
        (seq, table, window)
    );

    a1.app
        .send(Record::ChanClose(ChanClose { id: a1.opened.id }))
        .await;
    let end = end_of(&reader.app).await;
    assert_eq!(
        (end.req, end.id, end.slot, end.reason),
        (req, Some(a1.opened.id), Some(1), EndReason::SenderGone)
    );
    // The slot is free: a new app takes slot 2 and is told as a new session.
    let a2 = s.author("a2", "/ring/a2", ChannelMode::Latest).await;
    let told = opened_of(&reader.app).await;
    assert_eq!((told.id, told.slot), (a2.opened.id, 2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn own_slots_are_never_returned_to_their_author() {
    let t = solo_site().await;
    let s = site_of(&t);
    let a1 = s.author("a1", "/ring/a1", ChannelMode::Latest).await;
    // The author also listens (a Write grant reads): its own slot is in its process already.
    let listener = read_open(&a1.app, None, latest());
    a1.app.send(listener).await;
    assert!(
        a1.drain().await.is_empty(),
        "its own slot is not told to it"
    );

    let a2 = s.author("a2", "/ring/a2", ChannelMode::Latest).await;
    let Record::ReadOpened(told) = a1.next().await else {
        panic!("the other app's slot is told");
    };
    assert_eq!(told.id, a2.opened.id);
    assert!(a1.drain().await.is_empty(), "and only that");

    // The same app opens a second channel while it listens: that slot is its own too.
    let ring = n("/ring/a1b");
    let offered = CarrierHost::offer_ring(&t.host, &ring, 0, 1200)
        .await
        .unwrap();
    a1.app
        .send(Record::ChanOpen(ChanOpen {
            req: a1.app.req(),
            space: space(),
            mode: ChannelMode::Latest,
            ring_name: ring,
            ring_secret: Secret(offered.secret),
            relay_secret: Secret(offered.relay_secret),
            frame_max: 1200,
        }))
        .await;
    let Record::ChanOpened(more) = a1.next().await else {
        panic!("CHAN_OPENED expected");
    };
    assert_eq!(
        more.slot, 3,
        "the holder's third slot of the space and mode"
    );
    assert!(
        a1.drain()
            .await
            .iter()
            .all(|r| !matches!(r, Record::ReadOpened(_))),
        "its own new slot is not told to it"
    );

    // Named: the holder's own device, whose slots are the apps'.
    let named = read_open(&a1.app, Some(&this_device(&t.bed.node)), latest());
    a1.app.send(named).await;
    let Record::ReadOpened(again) = a1.next().await else {
        panic!("the named read tells the other slot too");
    };
    assert_eq!(again.id, a2.opened.id);
    assert!(a1.drain().await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_grant_is_needed_and_a_space_the_grant_does_not_name_is_answered_like_a_missing_one()
{
    let t = solo_site().await;
    t.bed.rig.auth.set("x", &[(n("/other/one"), Right::Read)]);
    let attached = t.bed.rig.attach("x");
    let app = &attached.app;
    let ask = |name: Name| {
        Record::ReadOpen(ReadOpen {
            req: app.req(),
            space: name,
            sender: None,
            modes: latest(),
            prefix: Name::root(),
            trust: Trust::Prompt,
            slot: None,
        })
    };
    // `space()` exists at the holder and is not named by the grant; `/other/two` exists nowhere.
    let (existing, missing) = (space(), n("/other/two"));
    let a = refused(app.call(ask(existing.clone())).await);
    let b = refused(app.call(ask(missing.clone())).await);
    assert_eq!(a.reason, b.reason);
    assert_eq!(a.next, b.next);
    let strip = |r: &super::wire::Refused, name: &Name| {
        r.text
            .clone()
            .unwrap()
            .replace(&name.to_string(), "<space>")
    };
    assert_eq!(
        strip(&a, &existing),
        strip(&b, &missing),
        "same words, the name aside"
    );
    assert_eq!(t.bed.rig.dispatcher.stats().reads, 0);
    assert_eq!(
        t.bed.rig.auth.asked_of("x").len(),
        2,
        "the panel is asked once for each space"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_follower_is_refused() {
    let dev = solo().await;
    let (node, _) = boot(&dev, cfg()).await;
    let _follower = node.follow(&space()).await.unwrap();
    let holder = HolderRig::over(node.handle(), None, limits());
    holder.auth.set("reader", &[(space(), Right::Read)]);
    let attached = holder.attach("reader");
    let r = refused(
        attached
            .app
            .call(read_open(&attached.app, None, latest()))
            .await,
    );
    assert!(
        r.text
            .as_deref()
            .unwrap()
            .contains("only follows the space"),
        "{:?}",
        r.text
    );
    assert_eq!(r.next, NextStep::AskOwner);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sixty_four_live_reads_then_too_many() {
    let t = solo_site().await;
    let s = site_of(&t);
    let reader = s.reader("reader");
    let me = this_device(&t.bed.node);
    let mut first = 0;
    for slot in 1..=64u16 {
        let mut record = read_open(&reader.app, Some(&me), latest());
        if let Record::ReadOpen(r) = &mut record {
            r.slot = Some(slot);
        }
        if slot == 1 {
            first = req_of(&record);
        }
        reader.app.send(record).await;
    }
    eventually("64 reads are live", || {
        t.bed.rig.dispatcher.stats().reads == 64
    })
    .await;
    let r = refused(
        reader
            .app
            .call(read_open(&reader.app, Some(&me), latest()))
            .await,
    );
    assert_eq!(r.reason, AttachReason::TooMany.number());
    assert_eq!(r.next, NextStep::FixRequest);
    assert!(r.text.unwrap().contains("64"));
    assert_eq!(t.bed.rig.dispatcher.stats().reads, 64);

    // One closed makes room for one.
    reader
        .app
        .send(Record::ReadClose(ReadClose { req: first }))
        .await;
    eventually("one read is gone", || {
        t.bed.rig.dispatcher.stats().reads == 63
    })
    .await;
    reader
        .app
        .send(read_open(&reader.app, Some(&me), latest()))
        .await;
    eventually("and one is live again", || {
        t.bed.rig.dispatcher.stats().reads == 64
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_app_that_dies_ends_its_channel_without_an_end_and_local_readers_get_read_end_sender_gone()
 {
    let t = solo_site().await;
    let s = site_of(&t);
    let reader = s.reader("reader");
    let listener = read_open(&reader.app, None, latest());
    let req = req_of(&listener);
    reader.app.send(listener).await;
    let mut a1 = s.author("a1", "/ring/a1", ChannelMode::Latest).await;
    let told = opened_of(&reader.app).await;
    assert_eq!(told.id, a1.opened.id);

    // The app dies: its link is gone, no `END` is sealed, the readers hear of it.
    a1.app.send(Record::Bye).await;
    let run = a1.run.take().unwrap();
    tokio::time::timeout(Duration::from_secs(20), run)
        .await
        .expect("the connection ends")
        .expect("without a panic");
    let end = end_of(&reader.app).await;
    assert_eq!(
        (end.req, end.id, end.slot, end.reason),
        (req, Some(a1.opened.id), Some(1), EndReason::SenderGone)
    );
    assert!(
        a1.drain()
            .await
            .iter()
            .all(|r| !matches!(r, Record::ChanEnd(_))),
        "a dead app is sent no CHAN_END"
    );
    assert_eq!(t.host.relay_unbinds.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_remote_sender_session_through_a_real_ask_is_held_and_renewed_and_the_relay_ring_is_made_once_and_shared_and_dropped_with_the_last_reader()
 {
    let t = remote2().await;
    let (alice, bob) = (t.alice(), t.bob());
    t.alice_sends(ChannelMode::Latest);
    let r1 = t.site().reader("r1");
    let r2 = t.site().reader("r2");
    let (open1, open2) = (
        read_open(&r1.app, Some(alice.name()), latest()),
        read_open(&r2.app, Some(alice.name()), latest()),
    );
    let (req1, req2) = (req_of(&open1), req_of(&open2));
    r1.app.send(open1).await;
    let o1 = opened_of(&r1.app).await;
    assert_eq!(o1.req, req1);
    assert_eq!(o1.sender, *alice.name());
    assert_eq!((o1.mode, o1.slot), (ChannelMode::Latest, 0));
    assert_eq!(o1.ring.owner, RingOwner::Relay);
    assert_eq!(o1.ring.name, ring_name(alice.name(), o1.id, &o1.ring.tag));
    assert_ne!(o1.ring.tag, [0; 8], "a relay ring has a random tag");

    // The session is the node's own, held and judged by its ask code.
    let session = bob.inner.chan.sessions.get(o1.id).expect("held");
    assert!(session.ended().is_none());
    let (key, epoch) = session.current_key().unwrap();
    assert_eq!((o1.key.0, o1.key_epoch), (*key.expose(), epoch));
    assert_eq!(Some(o1.sender_key), session.signer_public());
    assert_eq!(t.host.relay_ring_calls.load(Ordering::SeqCst), 1);

    // A second reader of the same channel shares the relay ring.
    r2.app.send(open2).await;
    let o2 = opened_of(&r2.app).await;
    assert_eq!(o2.req, req2);
    assert_eq!(
        (o2.id, o2.ring.name.clone(), o2.ring.secret.0),
        (o1.id, o1.ring.name.clone(), o1.ring.secret.0)
    );
    assert_eq!(o2.ring.tag, o1.ring.tag);
    assert_eq!(
        t.host.relay_ring_calls.load(Ordering::SeqCst),
        1,
        "one ring for the channel"
    );

    // The holder's node takes no frame of it: the readers read the ring.
    let cipher = FrameCipher::new(&key.frame_key(o1.id, epoch), o1.aead);
    let frame = data_frame(o1.id, epoch, &cipher);
    assert_eq!(
        bob.deliver_frame(frame, 7).await,
        Delivery::Dropped(Dropped::ReadsOnly)
    );
    assert_eq!(bob.inner.chan.readers.dropped.get(), 1);

    // Held and renewed: the node's pass asks alice again at 75 % of the lifetime.
    let before = alice.inner.chan.stats.answered.get();
    let installed = session.installed();
    bob.inner
        .chan_tick(Instant::now() + Duration::from_secs(2800))
        .await;
    eventually("alice answered the renewal", || {
        alice.inner.chan.stats.answered.get() > before && session.installed() > installed
    })
    .await;
    assert!(session.ended().is_none());
    assert_eq!(
        t.host.attach_calls.load(Ordering::SeqCst),
        0,
        "the node attached to no ring"
    );

    // The last reader drops the ring and the session; the first does neither.
    r1.app
        .send(Record::ReadClose(ReadClose { req: req1 }))
        .await;
    eventually("one read is gone", || {
        t.holder.dispatcher.stats().reads == 1
    })
    .await;
    assert_eq!(t.host.relay_rings_closed.load(Ordering::SeqCst), 0);
    assert!(bob.inner.chan.sessions.get(o1.id).is_some());
    r2.app
        .send(Record::ReadClose(ReadClose { req: req2 }))
        .await;
    eventually("the relay ring is closed", || {
        t.host.relay_rings_closed.load(Ordering::SeqCst) == 1
    })
    .await;
    eventually("the session is let go", || {
        bob.inner.chan.sessions.get(o1.id).is_none()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_held_for_readers_alone_asks_without_the_ring_and_an_items_makes_the_node_read_again()
 {
    let t = remote2().await;
    let (alice, bob) = (t.alice(), t.bob());
    let kinds = |only: bool| bob.inner.chan.rings.ask_carriers(!only);
    assert!(kinds(false).contains(&carrier::RING));
    let hold = bob
        .inner
        .chan_read_hold(&space(), &[ChannelMode::Latest], false);
    assert!(bob.inner.chan_reads_only(&space(), ChannelMode::Latest));
    assert!(!bob.inner.chan_reads_only(&space(), ChannelMode::Reliable));
    assert!(
        !kinds(bob.inner.chan_reads_only(&space(), ChannelMode::Latest)).contains(&carrier::RING)
    );
    // A `get` of the node's own takes the frames again.
    let heap = bob.space(&space()).unwrap();
    let items = heap
        .get(
            Select::Prefix(Name::root()),
            GetOptions {
                kept: false,
                ..GetOptions::default()
            },
        )
        .unwrap();
    assert!(!bob.inner.chan_reads_only(&space(), ChannelMode::Latest));
    assert!(bob.inner.chan_kept(&space(), ChannelMode::Latest));
    drop(items);
    assert!(
        bob.inner.chan_kept(&space(), ChannelMode::Latest),
        "the hold still stands"
    );
    drop(hold);
    assert!(!bob.inner.chan_kept(&space(), ChannelMode::Latest));
    let _ = alice;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_that_makes_no_relay_ring_refuses_a_named_read_and_says_what_to_implement() {
    let t = remote2().await;
    let alice = t.alice();
    t.alice_sends(ChannelMode::Latest);
    *t.host.refuse_relay_ring.lock() = Some(RingRefused::Unavailable(
        "this host cannot make a relay ring: implement offer_relay_ring".into(),
    ));
    let reader = t.site().reader("reader");
    let r = refused(
        reader
            .app
            .call(read_open(&reader.app, Some(alice.name()), latest()))
            .await,
    );
    assert_eq!(r.next, NextStep::FixLocal);
    assert!(r.text.unwrap().contains("offer_relay_ring"));
    assert_eq!(t.holder.dispatcher.stats().reads, 0, "nothing is left live");
    eventually("and the session is let go", || {
        t.bob().inner.chan.sessions.all().is_empty()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_withdrawn_grant_ends_reads_in_the_same_step_and_a_widened_one_sends_nothing() {
    let t = solo_site().await;
    let s = site_of(&t);
    let reader = s.reader("reader");
    let listener = read_open(&reader.app, None, latest());
    let req = req_of(&listener);
    reader.app.send(listener).await;
    let a1 = s.author("a1", "/ring/a1", ChannelMode::Latest).await;
    assert_eq!(opened_of(&reader.app).await.id, a1.opened.id);

    // Withdrawn: the whole read ends, before GRANT_CHANGED.
    t.bed
        .rig
        .auth
        .set("reader", &[(n("/other/one"), Right::Read)]);
    let end = end_of(&reader.app).await;
    assert_eq!(
        (end.req, end.id, end.slot, end.reason),
        (req, None, None, EndReason::GrantWithdrawn)
    );
    assert!(matches!(reader.app.recv().await, Record::GrantChanged(_)));
    assert_eq!(t.bed.rig.dispatcher.stats().reads, 0);

    // The read is over: a new slot is not told, and a widened grant sends the notice only.
    let _a2 = s.author("a2", "/ring/a2", ChannelMode::Latest).await;
    t.bed.rig.auth.set(
        "reader",
        &[(space(), Right::Own), (n("/other/one"), Right::Read)],
    );
    let Record::GrantChanged(_) = reader.app.recv().await else {
        panic!("a widened grant sends GRANT_CHANGED");
    };
    let rest: Vec<_> = reader
        .app
        .pending()
        .await
        .into_iter()
        .filter(|o| !matches!(o.record, Record::SpaceState(_)))
        .collect();
    assert!(rest.is_empty(), "nothing else: {rest:?}");
}

fn evidence_of(channel: u64, sender: &Name) -> ChannelEvidence {
    ChannelEvidence::new(
        EvidenceKind::Mismatch,
        channel,
        sender.clone(),
        0,
        7,
        Bytes::from_static(&[1; 60]),
        FaceId(9_001),
        Bytes::from_static(&[2; 60]),
        Timestamp(1),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn evidence_for_another_connections_channel_is_ignored_and_counted() {
    let t = remote2().await;
    let (alice, bob) = (t.alice(), t.bob());
    t.alice_sends(ChannelMode::Latest);
    let r1 = t.site().reader("r1");
    let r2 = t.site().reader("r2");
    r1.app
        .send(read_open(&r1.app, Some(alice.name()), latest()))
        .await;
    let o1 = opened_of(&r1.app).await;
    let heap = bob.space(&space()).unwrap();
    let mut alerts = state_feed(&heap, StateNotices::ALERTS);
    let stats = || t.holder.dispatcher.stats();

    // Another connection's evidence for a channel it does not read: counted, nothing raised.
    r2.app
        .send(Record::Evidence(Evidence {
            id: o1.id,
            evidence: evidence_of(o1.id, alice.name()),
        }))
        .await;
    eventually("counted", || stats().evidence_ignored == 1).await;
    // The reader's own evidence that names another channel than the one it says: the same.
    r1.app
        .send(Record::Evidence(Evidence {
            id: o1.id,
            evidence: evidence_of(o1.id ^ 1, alice.name()),
        }))
        .await;
    eventually("counted again", || stats().evidence_ignored == 2).await;
    assert_eq!(stats().evidence_reported, 0);
    assert!(bob.channel_evidence().is_empty());
    assert!(t.host.barred.lock().is_empty());

    // The reader's own, for the session it holds, that proves a frame of the channel that a
    // signed checkpoint of the sender, in whose range it lies, does not list. A reader holds the
    // channel key, so what this proves is that a holder of the key made the frame, not that it
    // came over the link: the holder counts and records the report and bars nothing, names no
    // device in an alert and keeps nothing in the node's evidence log.
    let keys = Mint::of(&o1);
    let forged = keys.data(5, b"forged");
    let genuine = keys.data(5, b"genuine");
    let signed = keys.checkpoint(&*alice.inner.signer, 5, 6, &[&genuine]);
    r1.app
        .send(Record::Evidence(Evidence {
            id: o1.id,
            evidence: keys.evidence(EvidenceKind::Mismatch, alice.name(), 5, &forged, &signed),
        }))
        .await;
    eventually("reported", || stats().evidence_reported == 1).await;
    assert!(
        bob.channel_evidence().is_empty(),
        "no entry in the node's log"
    );
    assert!(
        t.host.barred.lock().is_empty(),
        "no face is barred on a reader's word"
    );
    no_alert(&mut alerts).await;
    assert_eq!(stats().evidence_ignored, 2);
    assert_eq!(stats().evidence_unproven, 0);
}

/// Nothing says a device forged: no alert reaches the space's state feed in a moment.
async fn no_alert(alerts: &mut crate::chan::items::Items) {
    let alert = tokio::time::timeout(Duration::from_millis(300), async {
        loop {
            if let Err(GetNotice::Alert(alert)) = alerts.next().await.expect("the feed is open") {
                return alert;
            }
        }
    })
    .await;
    assert!(
        alert.is_err(),
        "an alert was raised on a reader's word: {alert:?}"
    );
}

/// What a reader of a session can make with what it was told (the key, the epoch, the AEAD): a
/// sealed frame of the channel, and a checkpoint that any signer signed. It cannot make a
/// signature of the sender's, which is what evidence is proved by.
struct Mint {
    id: u64,
    epoch: u32,
    cipher: FrameCipher,
}

impl Mint {
    fn of(o: &ReadOpened) -> Mint {
        Mint::under(o.id, o.key.0, o.key_epoch, o.aead)
    }

    fn under(id: u64, key: [u8; 32], epoch: u32, aead: crate::chan::aead::Aead) -> Mint {
        let frame_key = ChannelKey::from_bytes(key).frame_key(id, epoch);
        Mint {
            id,
            epoch,
            cipher: FrameCipher::new(&frame_key, aead),
        }
    }

    /// A sealed data frame at `seq0` with one message.
    fn data(&self, seq0: u64, payload: &[u8]) -> Bytes {
        let mut w = MessageWriter::new(
            SideClass::Stream,
            self.id,
            self.epoch as u8,
            seq0,
            1_200,
            1_200,
            MESSAGE_DEFAULT,
        )
        .unwrap();
        let name = [0x08, 0x01, b'a'];
        let mut m = OutMessage::new(1, payload);
        m.name = Some(&name);
        w.push(&m).unwrap();
        w.seal(&self.cipher).unwrap()
    }

    /// A checkpoint over `[lo, hi)` listing `frames` (each at the `seq0` it was made for: the
    /// range's first sequence for one frame), signed by `signer`, sealed at sequence `hi`.
    fn checkpoint(
        &self,
        signer: &dyn ndn_security::Signer,
        lo: u64,
        hi: u64,
        frames: &[&Bytes],
    ) -> Bytes {
        let entries: Vec<(u64, [u8; crate::chan::ring::HASH_LEN])> = frames
            .iter()
            .enumerate()
            .map(|(i, f)| (lo + i as u64, frame_hash(f)))
            .collect();
        let plaintext = checkpoint::sign(signer, self.id, self.epoch, lo, hi, &entries).unwrap();
        let header = Header::new(
            SideClass::Stream,
            SideKind::Checkpoint,
            self.id,
            self.epoch as u8,
            hi,
            0,
        )
        .unwrap();
        seal(&self.cipher, &header, &plaintext).unwrap()
    }

    fn evidence(
        &self,
        kind: EvidenceKind,
        sender: &Name,
        seq0: u64,
        frame: &Bytes,
        proof: &Bytes,
    ) -> ChannelEvidence {
        ChannelEvidence::new(
            kind,
            self.id,
            sender.clone(),
            self.epoch,
            seq0,
            frame.clone(),
            FaceId(9_001),
            proof.clone(),
            Timestamp(1),
        )
    }
}

/// Evidence that proves nothing from what the holder holds neither alerts nor bars: it is
/// dropped and counted. A reader tells the holder nothing it can believe by naming a session and
/// its sender: the frames must open under the channel's key, and what they contradict must be
/// the sender's signature.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn evidence_that_proves_nothing_neither_alerts_nor_bars() {
    let t = remote2().await;
    let (alice, bob) = (t.alice(), t.bob());
    t.alice_sends(ChannelMode::Latest);
    let reader = t.site().reader("reader");
    reader
        .app
        .send(read_open(&reader.app, Some(alice.name()), latest()))
        .await;
    let o = opened_of(&reader.app).await;
    let stats = || t.holder.dispatcher.stats();
    let keys = Mint::of(&o);
    let eve = ndn_security::Ed25519Signer::from_seed(&[9; 32], n("/eve/phone/KEY/1"));
    let (forged, genuine) = (keys.data(5, b"forged"), keys.data(5, b"genuine"));
    let sender = alice.name();
    let real = keys.checkpoint(&*alice.inner.signer, 5, 6, &[&genuine]);
    let other_key = Mint::under(o.id, [0x77; 32], o.key_epoch, o.aead);
    let other_channel = Mint::under(o.id ^ 1, o.key.0, o.key_epoch, o.aead);

    let mut said = 0;
    let mut tell = async |evidence: ChannelEvidence| {
        reader
            .app
            .send(Record::Evidence(Evidence { id: o.id, evidence }))
            .await;
        said += 1;
    };
    // Random octets.
    let junk = Bytes::from_static(&[7; 80]);
    tell(keys.evidence(EvidenceKind::Mismatch, sender, 5, &junk, &junk)).await;
    // A frame and a checkpoint sealed under a key that is not the channel's.
    let (f, c) = (
        other_key.data(5, b"forged"),
        other_key.checkpoint(&*alice.inner.signer, 5, 6, &[&genuine]),
    );
    tell(keys.evidence(EvidenceKind::Mismatch, sender, 5, &f, &c)).await;
    // The key is the channel's and the frame is another channel's.
    let f = other_channel.data(5, b"forged");
    tell(keys.evidence(EvidenceKind::Mismatch, sender, 5, &f, &real)).await;
    // A real frame and a real checkpoint that lists it: nothing is contradicted.
    let c = keys.checkpoint(&*alice.inner.signer, 5, 6, &[&genuine]);
    tell(keys.evidence(EvidenceKind::Mismatch, sender, 5, &genuine, &c)).await;
    // A checkpoint that contradicts the frame but is not the sender's (the key is eve's).
    let c = keys.checkpoint(&eve, 5, 6, &[&genuine]);
    tell(keys.evidence(EvidenceKind::Mismatch, sender, 5, &forged, &c)).await;
    // A checkpoint "that does not verify" which does.
    tell(keys.evidence(EvidenceKind::BadCheckpoint, sender, 6, &real, &Bytes::new())).await;
    // A conflict between a frame and itself.
    tell(keys.evidence(EvidenceKind::Conflict, sender, 5, &genuine, &genuine)).await;
    // A frame outside the range of the checkpoint.
    let c = keys.checkpoint(&*alice.inner.signer, 7, 8, &[&keys.data(7, b"x")]);
    tell(keys.evidence(EvidenceKind::Mismatch, sender, 5, &forged, &c)).await;

    eventually("every record is judged", || {
        stats().evidence_unproven + stats().evidence_ignored == said
    })
    .await;
    assert_eq!(stats().evidence_unproven, said, "each is counted unproven");
    assert_eq!(stats().evidence_reported, 0, "nothing was reported");
    assert!(bob.channel_evidence().is_empty(), "nothing enters the log");
    assert!(t.host.barred.lock().is_empty(), "no face is barred");
}

/// A conflict is two authentic frames at one sequence: kept, and neither face is named or
/// barred until a checkpoint says which frame is the sender's (as the node's own receivers).
/// A checkpoint that opens under the key and is not the sender's is a holder of the key's, and
/// does alert and bar.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proven_evidence_of_a_conflict_and_of_a_bad_checkpoint_is_recorded_and_bars_and_alerts_nothing()
 {
    let t = remote2().await;
    let (alice, bob) = (t.alice(), t.bob());
    t.alice_sends(ChannelMode::Latest);
    let reader = t.site().reader("reader");
    reader
        .app
        .send(read_open(&reader.app, Some(alice.name()), latest()))
        .await;
    let o = opened_of(&reader.app).await;
    let heap = bob.space(&space()).unwrap();
    let mut alerts = state_feed(&heap, StateNotices::ALERTS);
    let stats = || t.holder.dispatcher.stats();
    let keys = Mint::of(&o);
    let (one, two) = (keys.data(5, b"one"), keys.data(5, b"two"));

    reader
        .app
        .send(Record::Evidence(Evidence {
            id: o.id,
            evidence: keys.evidence(EvidenceKind::Conflict, alice.name(), 5, &two, &one),
        }))
        .await;
    eventually("conflict reported", || stats().evidence_reported == 1).await;
    assert!(
        bob.channel_evidence().is_empty(),
        "nothing enters the node's log"
    );
    assert!(t.host.barred.lock().is_empty());

    let eve = ndn_security::Ed25519Signer::from_seed(&[9; 32], n("/eve/phone/KEY/1"));
    let bad = keys.checkpoint(&eve, 5, 6, &[&one]);
    reader
        .app
        .send(Record::Evidence(Evidence {
            id: o.id,
            evidence: keys.evidence(
                EvidenceKind::BadCheckpoint,
                alice.name(),
                6,
                &bad,
                &Bytes::new(),
            ),
        }))
        .await;
    eventually("bad checkpoint reported", || stats().evidence_reported == 2).await;
    assert!(
        t.host.barred.lock().is_empty(),
        "a reader's own checkpoint under the key proves key possession, not a forged link"
    );
    assert!(bob.channel_evidence().is_empty());
    no_alert(&mut alerts).await;
    assert_eq!(stats().evidence_unproven, 0);
}

/// A sibling slot of this device: the checkpoints are the holder's own signatures. Evidence
/// that proves a forgery is counted and warned of, and bars no face and alerts nothing (the
/// frames came from an app's ring, not over a link); what proves nothing does neither.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn evidence_about_a_sibling_slot_is_proved_too_and_never_bars() {
    let t = solo_site().await;
    let s = site_of(&t);
    let reader = s.reader("reader");
    reader
        .app
        .send(read_open(&reader.app, None, latest()))
        .await;
    let _a1 = s.author("a1", "/ring/a1", ChannelMode::Latest).await;
    let o = opened_of(&reader.app).await;
    let node = &t.bed.node;
    let stats = || t.bed.rig.dispatcher.stats();
    let keys = Mint::of(&o);
    let (forged, genuine) = (keys.data(5, b"forged"), keys.data(5, b"genuine"));
    let device = node.name().clone();

    // Octets that are no frames, and a checkpoint that is not the holder's.
    let junk = Bytes::from_static(&[7; 80]);
    reader
        .app
        .send(Record::Evidence(Evidence {
            id: o.id,
            evidence: keys.evidence(EvidenceKind::Mismatch, &device, 5, &junk, &junk),
        }))
        .await;
    let eve = ndn_security::Ed25519Signer::from_seed(&[9; 32], n("/eve/phone/KEY/1"));
    let c = keys.checkpoint(&eve, 5, 6, &[&genuine]);
    reader
        .app
        .send(Record::Evidence(Evidence {
            id: o.id,
            evidence: keys.evidence(EvidenceKind::Mismatch, &device, 5, &forged, &c),
        }))
        .await;
    eventually("both unproven", || stats().evidence_unproven == 2).await;
    assert_eq!(stats().evidence_reported, 0);
    assert!(node.channel_evidence().is_empty());

    // The holder's own signature over a checkpoint that does not list the frame: proved.
    let c = keys.checkpoint(&*node.inner.signer, 5, 6, &[&genuine]);
    reader
        .app
        .send(Record::Evidence(Evidence {
            id: o.id,
            evidence: keys.evidence(EvidenceKind::Mismatch, &device, 5, &forged, &c),
        }))
        .await;
    eventually("reported", || stats().evidence_reported == 1).await;
    assert!(
        node.channel_evidence().is_empty(),
        "nothing in the node's log"
    );
    assert!(
        t.host.barred.lock().is_empty(),
        "an app's ring has no face to bar"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rekey_of_a_remote_senders_channel_is_pushed_as_read_rekey() {
    let t = remote2().await;
    let (alice, bob) = (t.alice(), t.bob());
    t.alice_sends(ChannelMode::Latest);
    let reader = t.site().reader("reader");
    reader
        .app
        .send(read_open(&reader.app, Some(alice.name()), latest()))
        .await;
    let o = opened_of(&reader.app).await;
    assert_eq!(o.key_epoch, 0);

    // Alice's lease for bob runs out and she re-keys; bob's next answer carries the new key.
    let (lapsed, _) = alice
        .inner
        .chan
        .channels
        .expire(Instant::now() + Duration::from_secs(4000));
    assert_eq!(lapsed.len(), 1);
    eventually("alice re-keyed", || {
        alice
            .inner
            .chan
            .channels
            .current(&space(), ChannelMode::Latest, 0)
            .is_some_and(|k| k.key_epoch == 1)
    })
    .await;
    bob.inner
        .chan_ask_slot(&space(), alice.name(), ChannelMode::Latest, Some(0))
        .await
        .expect("alice answers the new key");
    let Record::ReadRekey(rekey) = reader.app.recv().await else {
        panic!("READ_REKEY expected");
    };
    assert_eq!((rekey.id, rekey.key_epoch), (o.id, 1));
    assert_ne!(rekey.key.0, o.key.0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_read_opened_of_a_sibling_slot_carries_what_a_stock_receivers_session_gives_and_its_ring_verifies_the_holders_checkpoint()
 {
    let t = remote(&["/alice/laptop", "/bob/phone", "/carol/tablet"]).await;
    let (bob, carol, s) = (t.bob(), &t.rig.nodes[2], t.site());
    let a1 = s.author("a1", "/ring/a1", ChannelMode::Window).await;
    let reader = s.reader("reader");
    reader
        .app
        .send(read_open(
            &reader.app,
            None,
            Modes::only(ChannelMode::Window),
        ))
        .await;
    let o = opened_of(&reader.app).await;

    // What a stock receiver is given by the same holder for the same slot.
    let session = carol
        .inner
        .chan_ask_since(&space(), bob.name(), ChannelMode::Window, Some(1), None)
        .await
        .expect("bob answers a stock receiver");
    let terms = session.terms();
    let (key, epoch) = session.current_key().unwrap();
    assert_eq!(o.id, session.id());
    assert_eq!(
        (o.slot, o.mode, o.sender.clone()),
        (1, ChannelMode::Window, bob.name().clone())
    );
    assert_eq!(
        (o.key.0, o.key_epoch),
        (*key.expose(), epoch),
        "K and the epoch"
    );
    assert_eq!(o.aead, terms.aead);
    assert_eq!(o.ckpt_ms, terms.ckpt_ms);
    assert_eq!(
        (o.seq, o.table.clone(), o.window),
        (terms.seq, terms.table.clone(), terms.window)
    );
    assert_eq!(u64::from(o.frame_max), terms.frame_max);
    assert_eq!(
        Some(o.sender_key),
        session.signer_public(),
        "the holder's device key"
    );
    assert_eq!(Some(o.sender_key), bob.inner.chan_sender_key());
    assert!(
        terms.author.is_some(),
        "the session says the channel is delegated"
    );
    assert_eq!(o.ring.owner, RingOwner::Origin);
    assert_eq!(
        o.ring.secret.0, a1.offered.secret,
        "the ring the session offers"
    );
    assert_eq!(o.ring.name, a1.ring);

    // The reader attaches to the sibling's ring and verifies a checkpoint the holder signed,
    // from what READ_OPENED gave it alone.
    let attached = CarrierHost::attach_ring(&t.host, &o.ring.name, o.ring.secret.0)
        .await
        .expect("the reader attaches to the origin ring");
    let cipher = FrameCipher::new(
        &ChannelKey::from_bytes(o.key.0).frame_key(o.id, o.key_epoch),
        o.aead,
    );
    let frame = data_frame(o.id, o.key_epoch, &cipher);
    let entries = [(5u64, frame_hash(&frame))];
    let ask = request(&a1.app, o.id, o.key_epoch, 5, 6, &entries, false);
    a1.app.send(Record::CkptSign(ask)).await;
    // The welcomes the holder owes the author (one for the reader, one for the stock receiver)
    // come first; the signature is the record that answers the request.
    let signed = loop {
        match a1.next().await {
            Record::ReceiverAdded(_) => continue,
            Record::CkptSigned(signed) => break signed,
            other => panic!("CKPT_SIGNED expected: {other:?}"),
        }
    };
    let plaintext = checkpoint::sign_with(
        |_| Some(signed.signature),
        o.id,
        o.key_epoch,
        5,
        6,
        &entries,
    )
    .unwrap();
    let header = Header::new(
        SideClass::Stream,
        SideKind::Checkpoint,
        o.id,
        o.key_epoch as u8,
        6,
        0,
    )
    .unwrap();
    let checkpoint_frame = seal(&cipher, &header, &plaintext).unwrap();
    for frame in [frame.clone(), checkpoint_frame] {
        a1.offered.carrier.send_stream(frame).await.unwrap();
    }
    let RingItem::Frame(data) = attached.reader.recv_stream().await else {
        panic!("the data frame");
    };
    assert_eq!(data, frame);
    let RingItem::Frame(sealed) = attached.reader.recv_stream().await else {
        panic!("the checkpoint frame");
    };
    let opened = open(&cipher, sealed, 1 << 20).expect("opens under K from READ_OPENED");
    let record = checkpoint::Record::decode(opened.plaintext()).expect("a checkpoint");
    let public = Ed25519PublicKey::from_bytes(&o.sender_key).expect("a key");
    assert!(
        record.verify(o.id, o.key_epoch, &public),
        "the holder's signature verifies under the sender key READ_OPENED gave"
    );
}

/// A sealed data frame of channel `id` at sequence 5, as the app would write it.
fn data_frame(id: u64, epoch: u32, cipher: &FrameCipher) -> Bytes {
    let mut w = MessageWriter::new(
        SideClass::Stream,
        id,
        epoch as u8,
        5,
        1_200,
        1_200,
        MESSAGE_DEFAULT,
    )
    .unwrap();
    let name = [0x08, 0x01, b'a'];
    let mut m = OutMessage::new(1, b"one");
    m.name = Some(&name);
    w.push(&m).unwrap();
    w.seal(cipher).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_holders_own_slot_zero_is_told_to_readers_with_its_origin_ring_and_its_end_is_told() {
    let t = solo_site().await;
    let s = site_of(&t);
    let node = &t.bed.node;
    // A channel the holder made before the read: told when the listener opens.
    open_own_channel(node, ChannelMode::Latest);
    let reader = s.reader("reader");
    let listener = read_open(&reader.app, None, latest());
    let req = req_of(&listener);
    reader.app.send(listener).await;
    let o = opened_of(&reader.app).await;
    assert_eq!(
        (o.req, o.slot, o.sender.clone()),
        (req, 0, node.name().clone())
    );
    assert_eq!(o.ring.owner, RingOwner::Origin);
    assert_eq!(o.ring.name, ring_name(node.name(), o.id, &[0; 8]));
    assert!(
        t.host.ring(&o.ring.name).is_some(),
        "the host made the origin ring for the reader"
    );
    let own = node
        .inner
        .chan
        .channels
        .own_view(&space(), ChannelMode::Latest)
        .unwrap();
    assert_eq!(
        (o.id, o.key_epoch, o.key.0),
        (own.id, own.key_epoch, *own.key.expose())
    );
    assert_eq!(Some(o.sender_key), node.inner.chan_sender_key());

    // A channel in a mode the listener does not read is told to nobody.
    open_own_channel(node, ChannelMode::Reliable);
    // (the listener reads Latest only: nothing is told)
    assert_eq!(told_ids(&reader.app).await, Vec::<u64>::new());

    // Its end is told.
    node.inner.chan_close(&space(), ChannelMode::Latest, 0);
    let end = end_of(&reader.app).await;
    assert_eq!(
        (end.req, end.id, end.slot, end.reason),
        (req, Some(o.id), Some(0), EndReason::SenderGone)
    );

    // A new one is pushed when it opens.
    open_own_channel(node, ChannelMode::Latest);
    let again = tokio::time::timeout(Duration::from_secs(5), opened_of(&reader.app))
        .await
        .expect("a new slot 0 is pushed at once");
    assert_eq!(again.slot, 0);
    assert_ne!(again.id, o.id);
}

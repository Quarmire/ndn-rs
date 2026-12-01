//! The attached app's `emit` (R9, `SHAPES-ATTACH.md` §4.6, `SHAPES-RING.md` §6): the app seals,
//! the holder signs the 92-octet message, a stock receiver verifies. Two rigs:
//!
//! * **real**: a real forwarder with a stock receiving node (carol), bob as the holder with the
//!   real dispatcher and the in-memory ring host acting as the forwarder that reads the rings, and
//!   a real `AttachedNode` over the loopback link (what the two-host end-to-end of ndn-ext adds is
//!   the real ring and the real forwarder);
//! * **fake**: a driver speaks the holder's records by hand, to show what the app does with each.
//!
//! Every wait is bounded.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use ndn_foundation_types::Name;

use super::auth::Right;
use super::channel::Client;
use super::error_map::{AttachReason, CkptReason};
use super::holder_delegate_tests::limits;
use super::holder_kit::{App, Rig as HolderRig, peer_of};
use super::link::{AttachLink, CloseWhy};
use super::node::{AttachedConfig, AttachedNode};
use super::node_kit::{link_node_with, open_by_hand, relink, state_body};
use super::test_kit::pair_with;
use super::wire::Refused;
use super::wire::{
    ChanLimits, ChanOpened, CkptRefused, CkptSigned, ReceiverAdded, ReceiverWelcome, Record, Secret,
};
use crate::chan::aead::Aead;
use crate::chan::carrier::CarrierHost;
use crate::chan::ring_kit::Host;
use crate::chan::route_tests::{Rig, rig};
use crate::chan::rx_tests::{eventually, handle};
use crate::chan::tx::{HolderSigner, SignRequest};
use crate::chan::verbs::{EmitError, EmitOptions, GetOptions, Got, Kind, Select, Trust, Window};
use crate::chan::wire::ChannelMode;
use crate::error::NextStep;
use crate::node::tests::space;
use crate::space::Heap;
use crate::test_kit::n;

const WAIT: Duration = Duration::from_secs(10);

fn person() -> Name {
    n("/bob")
}

fn device() -> Name {
    n("/bob/phone")
}

fn config(app: &str) -> AttachedConfig {
    AttachedConfig::new(app).welcomed(person(), device())
}

fn options(mode: ChannelMode) -> EmitOptions {
    match mode {
        ChannelMode::Latest => EmitOptions::latest(),
        ChannelMode::Reliable => EmitOptions::reliable(),
        _ => EmitOptions::window(Window::DEFAULT),
    }
}

fn verified() -> GetOptions {
    GetOptions {
        kept: false,
        trust: Trust::Verified,
        ..GetOptions::default()
    }
}

/// The next item (a notice is skipped), within `WAIT`.
async fn item(items: &mut crate::chan::items::Items) -> Got {
    tokio::time::timeout(WAIT, async {
        loop {
            match items.next().await.expect("the stream is open") {
                Ok(got) => return got,
                Err(_notice) => {}
            }
        }
    })
    .await
    .expect("an item within 10 s")
}

// -- The real rig --------------------------------------------------------------------------------

pub(super) struct Flow {
    pub(super) rig: Rig,
    pub(super) host: Arc<Host>,
    pub(super) holder: HolderRig,
}

pub(super) async fn flow() -> Flow {
    flow_over(rig(true).await).await
}

/// A holder (bob's node) with a ring host over `rig`, as `flow` makes it.
pub(super) async fn flow_over(rig: Rig) -> Flow {
    let host = Host::new();
    let bob = handle(rig.bob());
    bob.attach_ring_host(Arc::new(Arc::clone(&host)));
    // The forwarder that reads the rings and carries their frames onward: bob's link carrier.
    host.relay_to(
        rig.bob()
            .inner
            .chan
            .tx
            .carrier
            .get()
            .expect("bob has a forwarder"),
        Arc::clone(&rig.bob().inner.chan.route),
    );
    let holder = HolderRig::over(bob, None, limits());
    Flow { rig, host, holder }
}

impl Flow {
    pub(super) async fn app(&self, name: &str) -> (AttachedNode, Heap) {
        self.holder.auth.set(name, &[(space(), Right::Write)]);
        let linked = link_node_with(&self.holder, name, |c| *c = config(name));
        linked
            .node
            .attach_ring_host(Arc::new(Arc::clone(&self.host)));
        let heap = linked.node.open(&space()).await.expect("the app opens it");
        (linked.node, heap)
    }

    fn carol(&self, opts: GetOptions) -> crate::chan::items::Items {
        self.rig
            .carol()
            .space(&space())
            .unwrap()
            .get(Select::Prefix(Name::root()), opts)
            .expect("carol is a member")
    }

    async fn ask(&self, mode: ChannelMode) {
        self.rig
            .carol()
            .ask_channel_in(&space(), self.rig.bob().name(), mode)
            .await
            .expect("the holder answers the ask");
    }
}

async fn emits_and_a_remote_device_gets_verified_items(mode: ChannelMode) {
    let f = flow().await;
    let (_node, heap) = f.app("app").await;
    let mut items = f.carol(verified());
    // The first emission opens the channel (and reaches nobody: no receiver yet).
    heap.emit(&n("/first"), Bytes::from_static(b"zero"), options(mode))
        .await
        .expect("the first emission opens the channel");
    f.ask(mode).await;
    for i in 0..3u8 {
        heap.emit(&n("/x"), Bytes::from(vec![b'a' + i; 8]), options(mode))
            .await
            .expect("an open channel takes it");
    }
    let got = item(&mut items).await;
    assert!(
        matches!(got.kind, Kind::Emitted(ref e) if e.slot == 1 && e.verified),
        "{got:?}"
    );
    assert_eq!(got.author.writer, device());
    assert!(
        f.holder.dispatcher.stats().ckpt_signed >= 1,
        "a receiver that verifies only acts on a checkpoint the holder signed"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attached_app_emits_and_a_remote_device_gets_verified_items_through_the_holders_signature_latest()
 {
    emits_and_a_remote_device_gets_verified_items(ChannelMode::Latest).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attached_app_emits_and_a_remote_device_gets_verified_items_through_the_holders_signature_reliable()
 {
    emits_and_a_remote_device_gets_verified_items(ChannelMode::Reliable).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attached_app_emits_and_a_remote_device_gets_verified_items_through_the_holders_signature_window()
 {
    emits_and_a_remote_device_gets_verified_items(ChannelMode::Window).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_attached_apps_frames_never_cross_the_holder() {
    let f = flow().await;
    let (node, heap) = f.app("app").await;
    let mut items = f.carol(verified());
    heap.emit(
        &n("/first"),
        Bytes::from_static(b"0"),
        EmitOptions::reliable(),
    )
    .await
    .unwrap();
    f.ask(ChannelMode::Reliable).await;
    for i in 0..300u32 {
        heap.emit(
            &n("/x"),
            Bytes::from(i.to_be_bytes().to_vec()),
            EmitOptions::reliable(),
        )
        .await
        .unwrap();
    }
    let _ = item(&mut items).await;
    let (datagrams, stream) = f
        .host
        .all()
        .iter()
        .map(|r| r.published())
        .fold((0, 0), |(d, s), (rd, rs)| (d + rd, s + rs));
    let octets: usize = f
        .host
        .all()
        .iter()
        .flat_map(|r| r.log())
        .map(|(_, b)| b.len())
        .sum();
    assert!(
        datagrams + stream >= 2 && octets >= 300 * 4,
        "the ring carried the frames: {datagrams} + {stream}, {octets} octets"
    );
    // What the holder handled: the app's records, never a frame. A frame is not a record; each
    // record is a request, and these are the opens, the state answers and the checkpoint
    // requests of 92 octets of message, which the holder counted.
    let stats = f.holder.dispatcher.stats();
    let requests = stats.records;
    assert!(
        requests < 40,
        "the holder read {requests} records for {datagrams} + {stream} frames and 300 messages"
    );
    assert!(
        node.shared().chan.stats.ckpt_signed.load(Ordering::Acquire) >= 1,
        "the checkpoints were signed one request each"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_attached_apps_two_slots_a_remote_receiver_holds_both() {
    let f = flow().await;
    let (_a, one) = f.app("one").await;
    let (_b, two) = f.app("two").await;
    let mut items = f.carol(verified());
    one.emit(&n("/a"), Bytes::from_static(b"x"), EmitOptions::reliable())
        .await
        .unwrap();
    two.emit(&n("/b"), Bytes::from_static(b"y"), EmitOptions::reliable())
        .await
        .unwrap();
    f.ask(ChannelMode::Reliable).await;
    // The second slot is asked for by its number.
    f.rig
        .carol()
        .inner
        .chan_ask_since(
            &space(),
            f.rig.bob().name(),
            ChannelMode::Reliable,
            Some(2),
            None,
        )
        .await
        .expect("slot 2 answers");
    one.emit(&n("/a"), Bytes::from_static(b"x2"), EmitOptions::reliable())
        .await
        .unwrap();
    two.emit(&n("/b"), Bytes::from_static(b"y2"), EmitOptions::reliable())
        .await
        .unwrap();
    let mut slots = std::collections::BTreeSet::new();
    for _ in 0..2 {
        if let Kind::Emitted(e) = item(&mut items).await.kind {
            slots.insert(e.slot);
        }
    }
    assert_eq!(slots, [1, 2].into(), "both authors' items arrive");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attached_get_reads_the_apps_own_emission_in_process_verified_true() {
    let f = flow().await;
    let (_node, heap) = f.app("app").await;
    let mut own = heap
        .get(Select::Prefix(Name::root()), verified())
        .expect("a get of the attached space");
    // No receiver, no ring reader: the emission still reaches the app's own get, before sealing.
    heap.emit(
        &n("/me"),
        Bytes::from_static(b"mine"),
        EmitOptions::reliable(),
    )
    .await
    .unwrap();
    let got = item(&mut own).await;
    assert_eq!(&got.bytes[..], b"mine");
    match got.kind {
        Kind::Emitted(e) => assert!(e.verified && e.slot == 1, "{e:?}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(f.host.all().len(), 1, "one ring, the app's");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_attached_app_holds_no_connection_to_a_forwarder() {
    let f = flow().await;
    let (node, heap) = f.app("app").await;
    heap.emit(&n("/me"), Bytes::from_static(b"x"), EmitOptions::latest())
        .await
        .unwrap();
    // What the app made: a ring and nothing else; the relay slot is bound by the holder, for the
    // channel's id, and never by the app.
    assert_eq!(f.host.delegated_calls.load(Ordering::SeqCst), 1);
    assert_eq!(f.host.relay_binds.load(Ordering::SeqCst), 1);
    assert_eq!(f.host.offers.load(Ordering::SeqCst), 0);
    let ring = f.host.all().pop().expect("the ring");
    assert!(ring.relay_bound.lock().is_some(), "bound by the holder");
    // The app's node has no engine, no carrier of its own and no node: its channel table is all.
    assert_eq!(node.shared().chan.open_count(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stock_receiver_is_not_sent_on_a_futile_ring_attach_and_reads_the_route() {
    let f = flow().await;
    let other = Host::new();
    handle(f.rig.carol()).attach_ring_host(Arc::new(Arc::clone(&other)));
    let (_node, heap) = f.app("app").await;
    heap.emit(
        &n("/first"),
        Bytes::from_static(b"0"),
        EmitOptions::reliable(),
    )
    .await
    .unwrap();
    let info = f
        .rig
        .carol()
        .ask_channel_in(&space(), f.rig.bob().name(), ChannelMode::Reliable)
        .await
        .expect("the holder answers");
    assert!(info.delegated);
    assert_eq!(
        other.attach_calls.load(Ordering::SeqCst),
        0,
        "the session offers no ring, so the receiver does not try one"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ask_that_lists_the_ring_over_a_hop_with_no_stream_is_refused_for_a_delegated_channel() {
    let f = flow().await;
    handle(f.rig.carol()).attach_ring_host(Arc::new(Arc::clone(&Host::new())));
    let (_node, heap) = f.app("app").await;
    heap.emit(
        &n("/first"),
        Bytes::from_static(b"0"),
        EmitOptions::reliable(),
    )
    .await
    .unwrap();
    for link in &f.rig.links {
        link.no_stream_hop.store(true, Ordering::SeqCst);
    }
    let refused = f
        .rig
        .carol()
        .ask_channel_in(&space(), f.rig.bob().name(), ChannelMode::Reliable)
        .await
        .expect_err("the hop has no stream and no ring is offered");
    let text = format!("{refused:?}");
    assert!(text.contains("NoStream"), "{text}");
    assert_eq!(
        f.holder.dispatcher.delegate().unwrap().live_count(),
        1,
        "the channel stays; the asker's place was given back"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_holder_that_dies_ends_the_apps_channels_in_a_second_and_the_new_holder_issues_new_ones()
{
    let f = flow().await;
    let linked = {
        f.holder.auth.set("app", &[(space(), Right::Write)]);
        let linked = link_node_with(&f.holder, "app", |c| *c = config("app"));
        linked.node.attach_ring_host(Arc::new(Arc::clone(&f.host)));
        linked
    };
    let heap = linked.node.open(&space()).await.unwrap();
    heap.emit(&n("/a"), Bytes::from_static(b"1"), EmitOptions::reliable())
        .await
        .unwrap();
    let first = f.holder.dispatcher.delegate().unwrap().issuance_log()[0].id;
    // The holder's end of the link goes: the app learns, and its channel stops sealing.
    linked.link.close(CloseWhy::Normal);
    tokio::time::timeout(Duration::from_secs(1), linked.node.lost())
        .await
        .expect("the loss is told in a second");
    let chan = &linked.node.shared().chan;
    assert_eq!(chan.open_count(), 0);
    assert_eq!(chan.stats.lost.load(Ordering::Acquire), 1);
    let err = heap
        .emit(&n("/a"), Bytes::from_static(b"2"), EmitOptions::reliable())
        .await
        .unwrap_err();
    assert!(matches!(err, EmitError::NotReady { .. }), "{err:?}");
    eventually("the ring is closed", || {
        f.host.delegated_closed.load(Ordering::SeqCst) == 1
    })
    .await;
    // A new holder (a new link) issues a new channel: new id, new ring.
    linked
        .node
        .rebind(relink(&f.holder, "app"))
        .await
        .expect("the new holder is reached");
    heap.emit(&n("/a"), Bytes::from_static(b"3"), EmitOptions::reliable())
        .await
        .expect("the next emit opens a new channel");
    let log = f.holder.dispatcher.delegate().unwrap().issuance_log();
    let second = log.last().unwrap().id;
    assert_ne!(first, second);
    assert_eq!(chan.stats.opened.load(Ordering::Acquire), 2);
}

// -- The fake holder -----------------------------------------------------------------------------------

struct Fake {
    node: AttachedNode,
    app: App,
    heap: Heap,
    host: Arc<Host>,
    id: u64,
    reader: Option<crate::chan::carrier::RingAttached>,
}

pub(super) fn opened(req: u64, id: u64, witness: bool, ckpt_ms: u64) -> Record {
    Record::ChanOpened(ChanOpened {
        req,
        id,
        slot: 1,
        key: Secret([9; 32]),
        key_epoch: 0,
        aead: Aead::preferred(),
        ckpt_ms,
        limits: ChanLimits {
            frame_max: 1_200,
            outstanding: 4,
            sign_ms: 250,
            list_max: 4096,
            span_max: 1 << 24,
            silent_ms: 1_000,
        },
        witness,
    })
}

async fn recv(app: &App) -> Record {
    tokio::time::timeout(WAIT, app.recv())
        .await
        .expect("a record within 10 s")
}

/// An app whose holder is a driver: the node, the driver's end, the space opened.
async fn fake_node() -> (AttachedNode, App, Heap, Arc<Host>) {
    let (holder_end, app_end) = pair_with(peer_of("app"), peer_of("the-holder"));
    let node = AttachedNode::new(Arc::new(app_end), config("app"));
    let host = Host::new();
    node.attach_ring_host(Arc::new(Arc::clone(&host)));
    let app = App::new(holder_end);
    let heap = open_by_hand(&node, &app, &space(), state_body(Right::Write)).await;
    (node, app, heap, host)
}

/// Open a channel by hand (the driver answers `CHAN_OPEN`), welcome one receiver, attach a reader
/// to the ring so the welcome's gate opens, and return when the app has the channel.
async fn fake(witness: bool, ckpt_ms: u64) -> Fake {
    let (node, app, heap, host) = fake_node().await;
    let emitting = {
        let heap = heap.clone();
        tokio::spawn(async move {
            heap.emit(
                &n("/first"),
                Bytes::from_static(b"0"),
                EmitOptions::reliable(),
            )
            .await
        })
    };
    let Record::ChanOpen(open) = recv(&app).await else {
        panic!("the first emit sends CHAN_OPEN");
    };
    assert_eq!(open.space, space());
    assert_eq!(open.mode, ChannelMode::Reliable);
    app.send(opened(open.req, 7, witness, ckpt_ms)).await;
    emitting.await.unwrap().expect("the open is answered");
    app.send(Record::ReceiverAdded(ReceiverAdded {
        id: 7,
        welcome: ReceiverWelcome::Fresh,
    }))
    .await;
    eventually("the app welcomed the receiver", || {
        node.shared()
            .chan
            .stats
            .receivers_added
            .load(Ordering::Acquire)
            == 1
    })
    .await;
    // The reader attaches after the welcome was queued, as a receiver does.
    let reader = host
        .attach_ring(&open.ring_name, open.ring_secret.0)
        .await
        .expect("the ring is the app's");
    Fake {
        node,
        app,
        heap,
        host,
        id: 7,
        reader: Some(reader),
    }
}

impl Fake {
    /// The next `CKPT_SIGN` (answering `CHAN_STATE_ASK`s on the way is not needed here).
    async fn ckpt(&self) -> super::wire::CkptSign {
        loop {
            if let Record::CkptSign(r) = recv(&self.app).await {
                return r;
            }
        }
    }

    async fn emit(&self, i: u8) {
        self.heap
            .emit(&n("/m"), Bytes::from(vec![i; 4]), EmitOptions::reliable())
            .await
            .expect("an open channel takes it");
    }

    fn stats(&self) -> &Arc<super::channel::ChanStats> {
        &self.node.shared().chan.stats
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_last_handle_dropped_writes_the_end_and_then_tells_the_holder_the_channel_is_closed() {
    let f = fake(false, 3_600_000).await;
    f.emit(1).await;
    let Fake {
        node,
        app,
        heap,
        host,
        id,
        ..
    } = f;
    let ring = host.all().pop().expect("the app's ring");
    // The welcome and the first frames are out before the close is measured.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let before = ring.log().len();
    drop(heap);
    loop {
        match recv(&app).await {
            Record::ChanClose(c) => {
                assert_eq!(c.id, id);
                break;
            }
            // The END's checkpoint is signed by the holder like any other: nobody answers here.
            Record::CkptSign(_) | Record::ChanStateAsk(_) | Record::Release(_) => {}
            other => panic!("{other:?}"),
        }
    }
    let written = ring.log();
    assert!(
        written[before..].iter().any(|(_, frame)| {
            crate::chan::frame::Header::decode(frame)
                .is_ok_and(|h| h.kind == ndn_transport::SideKind::Control)
        }),
        "the END (a control frame) was written before the holder was told"
    );
    assert_eq!(node.shared().chan.open_count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_apps_state_answer_names_its_next_sequence_and_a_rekey_is_taken_at_the_next_frame() {
    let f = fake(false, 3_600_000).await;
    f.app
        .send(Record::ChanStateAsk(super::wire::ChanStateAsk {
            req: 1,
            id: f.id,
        }))
        .await;
    let Record::ChanState(state) = recv(&f.app).await else {
        panic!("the app answers a state ask");
    };
    assert_eq!((state.id, state.req), (7, 1));
    assert!(
        state.seq >= 2,
        "the first emission took a sequence: {}",
        state.seq
    );
    // A re-key: the next frame sealed is under the new epoch.
    f.app
        .send(Record::Rekey(super::wire::Rekey {
            id: f.id,
            key: Secret([5; 32]),
            key_epoch: 1,
        }))
        .await;
    f.emit(1).await;
    let ring = f.host.all().pop().unwrap();
    eventually("a frame was written", || {
        ring.published().0 + ring.published().1 >= 2
    })
    .await;
    let epoch = f
        .node
        .shared()
        .chan
        .channel_of(f.id)
        .map(|c| c.tx.live().key_epoch.load(Ordering::Acquire));
    assert_eq!(epoch, Some(1));
}

/// A refusal of a checkpoint, answered by the driver for the first `CKPT_SIGN` it reads.
async fn refuse_first(
    f: &Fake,
    reason: CkptReason,
    retry_ms: Option<u64>,
) -> super::wire::CkptSign {
    f.emit(1).await;
    let request = f.ckpt().await;
    f.app
        .send(Record::CkptRefused(CkptRefused {
            req: request.req,
            id: request.id,
            reason,
            text: Some("the holder's words".into()),
            retry_ms,
        }))
        .await;
    request
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ckpt_refused_for_each_reason_is_handled_and_none_loops_silently() {
    // Recoverable: the range is given up, or the next is built later; the channel goes on.
    for (reason, counter) in [
        (CkptReason::Rewind, 0),
        (CkptReason::ListDiffers, 1),
        (CkptReason::EpochStale, 2),
    ] {
        let f = fake(false, 20).await;
        refuse_first(&f, reason, None).await;
        let stats = f.stats();
        let counted = [
            &stats.ckpt_rewound,
            &stats.ckpt_list_differs,
            &stats.ckpt_stale,
        ][counter];
        eventually("the refusal is counted", || {
            counted.load(Ordering::Acquire) == 1
        })
        .await;
        assert_eq!(
            f.node.shared().chan.open_count(),
            1,
            "{reason:?}: the channel goes on"
        );
        assert_eq!(f.node.shared().chan.tx_stats().checkpoint_failed.get(), 1);
    }
    // Rate: the app waits what it is told and asks again within the deadline.
    let f = fake(false, 20).await;
    let first = refuse_first(&f, CkptReason::Rate, Some(20)).await;
    let again = f.ckpt().await;
    assert_ne!(first.req, again.req, "a new request");
    assert_eq!(first.message, again.message, "for the same range");
    assert_eq!(f.stats().ckpt_rate_waits.load(Ordering::Acquire), 1);
    // The rest are bugs or attacks: loud, the channel closed at the holder, the next emit opens
    // another.
    for reason in [
        CkptReason::Malformed,
        CkptReason::NotYours,
        CkptReason::SpanTooBig,
        CkptReason::TooMany,
        CkptReason::ListRequired,
    ] {
        let f = fake(false, 20).await;
        refuse_first(&f, reason, None).await;
        loop {
            if let Record::ChanClose(c) = recv(&f.app).await {
                assert_eq!(c.id, f.id, "{reason:?}");
                break;
            }
        }
        assert_eq!(f.stats().broken.load(Ordering::Acquire), 1, "{reason:?}");
        assert_eq!(f.node.shared().chan.open_count(), 0, "{reason:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_unanswered_for_250_ms_is_a_failed_checkpoint_and_its_frames_stay() {
    let f = fake(false, 20).await;
    f.emit(1).await;
    let asked = f.ckpt().await;
    assert!(asked.list.is_none(), "an unwitnessed channel sends no list");
    assert_eq!(asked.message.len(), 92);
    eventually("the deadline passes", || {
        f.stats().ckpt_deadline.load(Ordering::Acquire) == 1
    })
    .await;
    assert_eq!(f.node.shared().chan.tx_stats().checkpoint_failed.get(), 1);
    assert_eq!(f.node.shared().chan.open_count(), 1, "the channel goes on");
    // The next request (the period asks again) lists the same frames.
    let again = f.ckpt().await;
    let (a, b) = (
        crate::chan::checkpoint::Message::parse(&asked.message).unwrap(),
        crate::chan::checkpoint::Message::parse(&again.message).unwrap(),
    );
    assert_eq!(
        a.lo, b.lo,
        "the frames the failed request listed are listed again"
    );
    assert!(b.hi >= a.hi && b.n >= a.n);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_app_sends_the_list_only_when_the_channel_is_witnessed() {
    let f = fake(true, 20).await;
    f.emit(1).await;
    let asked = f.ckpt().await;
    let list = asked.list.expect("a witnessed channel sends its list");
    assert_eq!(
        list.len() % 24,
        0,
        "seq0 and a 16-octet hash for each frame"
    );
    assert!(!list.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_most_four_requests_are_outstanding_for_a_channel_and_they_are_answered_in_order() {
    let (node, app, _heap, _host) = fake_node().await;
    let limits = ChanLimits {
        frame_max: 1_200,
        outstanding: 4,
        sign_ms: 250,
        list_max: 4096,
        span_max: 1 << 24,
        silent_ms: 1_000,
    };
    let client = Arc::new(Client::new(
        node.shared(),
        &node.shared().chan.stats,
        7,
        &limits,
        false,
    ));
    let request = |lo: u64| SignRequest {
        channel: 7,
        key_epoch: 0,
        message: [lo as u8; 92],
        octets: 1,
        entries: &[],
    };
    let requests: Vec<SignRequest> = (1..=6).map(request).collect();
    let signing = futures::future::join_all(requests.iter().map(|r| client.sign(r)));
    let driver = async {
        let mut seen = Vec::new();
        for _ in 0..4 {
            let Record::CkptSign(r) = recv(&app).await else {
                panic!("a CKPT_SIGN");
            };
            seen.push(r);
        }
        // The fifth and sixth wait for an answer.
        assert!(
            tokio::time::timeout(Duration::from_millis(60), app.recv())
                .await
                .is_err(),
            "four are outstanding and no fifth is sent"
        );
        let answer = |r: &super::wire::CkptSign| {
            Record::CkptSigned(CkptSigned {
                req: r.req,
                id: r.id,
                signature: [3; 64],
            })
        };
        app.send(answer(&seen[0])).await;
        app.send(answer(&seen[1])).await;
        for _ in 0..2 {
            let Record::CkptSign(r) = recv(&app).await else {
                panic!("a CKPT_SIGN");
            };
            seen.push(r);
        }
        for r in &seen[2..] {
            app.send(answer(r)).await;
        }
        seen
    };
    let (outcomes, seen) = tokio::join!(signing, driver);
    assert_eq!(seen.len(), 6);
    assert!(
        outcomes
            .iter()
            .all(|o| *o == crate::chan::tx::SignOutcome::Signed([3; 64])),
        "{outcomes:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_emission_not_yet_sealed_at_a_holder_loss_is_lost_and_told() {
    let f = fake(false, 20).await;
    f.emit(1).await;
    // The checkpoint waits for its signature; what is emitted now is behind it, unsealed.
    let _asked = f.ckpt().await;
    for i in 2..5 {
        f.emit(i).await;
    }
    f.app.link.close(CloseWhy::Normal);
    tokio::time::timeout(Duration::from_secs(2), f.node.lost())
        .await
        .expect("the loss is told");
    let lost = f.stats().lost_unsealed.load(Ordering::Acquire);
    assert!(lost >= 1, "{lost} emissions were lost with the holder");
    assert_eq!(f.stats().lost.load(Ordering::Acquire), 1);
    let err = f
        .heap
        .emit(&n("/m"), Bytes::from_static(b"x"), EmitOptions::reliable())
        .await
        .unwrap_err();
    assert!(matches!(err, EmitError::NotReady { .. }), "{err:?}");
    drop(f.reader);
}

/// The refusals of `CHAN_OPEN`, each as the `EmitError` of SHAPES-ATTACH §4.6's table.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn emit_refusals_map_to_emit_error_variants_with_the_tables_next_steps() {
    let (_node, app, heap, _host) = fake_node().await;
    let attach =
        |reason, next| move |req| Refused::attach(req, reason, next, "the holder's words", None);
    type Make = Box<dyn Fn(u64) -> Refused + Send + Sync>;
    type Check = Box<dyn Fn(&EmitError) -> bool + Send + Sync>;
    let rows: Vec<(&str, Make, Check, NextStep)> = vec![
        (
            "129 NotGranted",
            Box::new(attach(AttachReason::NotGranted, NextStep::AskOwner)),
            Box::new(
                |e| matches!(e, EmitError::NotWriter { why, .. } if why.contains("holder's words")),
            ),
            NextStep::AskOwner,
        ),
        (
            "130 AuthorsFull",
            Box::new(attach(AttachReason::AuthorsFull, NextStep::FixRequest)),
            Box::new(|e| {
                matches!(e, EmitError::FixRequest { why }
                    if why.contains("seven apps already write") && why.contains("Reliable")
                        && why.contains("close one or use another mode"))
            }),
            NextStep::FixRequest,
        ),
        (
            "131 OpenRefused",
            Box::new(attach(AttachReason::OpenRefused, NextStep::FixRequest)),
            Box::new(|e| matches!(e, EmitError::FixRequest { .. })),
            NextStep::FixRequest,
        ),
        (
            "16 NotWriter",
            Box::new(|req| {
                Refused::from_emit(
                    req,
                    &EmitError::NotWriter {
                        space: space(),
                        why: "w".into(),
                    },
                )
            }),
            Box::new(|e| matches!(e, EmitError::NotWriter { .. })),
            NextStep::AskOwner,
        ),
        (
            "17 NotReady",
            Box::new(|req| {
                Refused::from_emit(
                    req,
                    &EmitError::NotReady {
                        space: space(),
                        why: "r".into(),
                    },
                )
            }),
            Box::new(|e| matches!(e, EmitError::NotReady { .. })),
            NextStep::RetryLater,
        ),
        (
            "23 Local",
            Box::new(|req| Refused::from_emit(req, &EmitError::Local { reason: "l".into() })),
            Box::new(|e| matches!(e, EmitError::Local { .. })),
            NextStep::FixLocal,
        ),
        (
            "132 TooMany",
            Box::new(attach(AttachReason::TooMany, NextStep::FixRequest)),
            Box::new(|e| {
                matches!(
                    e,
                    EmitError::TooLarge {
                        what: "channels of one app",
                        ..
                    }
                )
            }),
            NextStep::FixRequest,
        ),
        (
            "128 NotAttached",
            Box::new(attach(AttachReason::NotAttached, NextStep::RetryLater)),
            Box::new(|e| matches!(e, EmitError::NotReady { .. })),
            NextStep::RetryLater,
        ),
        (
            "133 Busy",
            Box::new(attach(AttachReason::Busy, NextStep::RetryLater)),
            Box::new(|e| matches!(e, EmitError::NotReady { .. })),
            NextStep::RetryLater,
        ),
        (
            "128 with no delegate: the holder's words, not retry",
            Box::new(attach(AttachReason::NotAttached, NextStep::FixRequest)),
            Box::new(
                |e| matches!(e, EmitError::FixRequest { why } if why.contains("holder's words")),
            ),
            NextStep::FixRequest,
        ),
    ];
    for (row, make, matches, next) in rows {
        let emitting = {
            let heap = heap.clone();
            tokio::spawn(async move {
                heap.emit(&n("/m"), Bytes::from_static(b"x"), EmitOptions::reliable())
                    .await
            })
        };
        let Record::ChanOpen(open) = recv(&app).await else {
            panic!("{row}: CHAN_OPEN");
        };
        app.send(Record::Refused(make(open.req))).await;
        let err = emitting.await.unwrap().expect_err(row);
        assert!(matches(&err), "{row}: {err:?}");
        assert_eq!(err.next(), next, "{row}: {err:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_with_no_ring_host_or_a_host_that_makes_no_ring_says_what_to_do() {
    let (holder_end, app_end) = pair_with(peer_of("app"), peer_of("the-holder"));
    let node = AttachedNode::new(Arc::new(app_end), config("app"));
    let app = App::new(holder_end);
    let heap = open_by_hand(&node, &app, &space(), state_body(Right::Write)).await;
    let err = heap
        .emit(&n("/m"), Bytes::from_static(b"x"), EmitOptions::reliable())
        .await
        .unwrap_err();
    assert!(
        matches!(&err, EmitError::Local { reason } if reason.contains("attach_ring_host")),
        "{err:?}"
    );
    let host = Host::new();
    *host.refuse_delegated.lock() = Some(crate::chan::carrier::RingRefused::Unavailable(
        "no descriptors left".into(),
    ));
    node.attach_ring_host(Arc::new(host) as Arc<dyn CarrierHost>);
    let err = heap
        .emit(&n("/m"), Bytes::from_static(b"x"), EmitOptions::reliable())
        .await
        .unwrap_err();
    assert!(
        matches!(&err, EmitError::Local { reason } if reason.contains("no descriptors")),
        "{err:?}"
    );
    assert_eq!(err.next(), NextStep::FixLocal);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), app.recv())
            .await
            .is_err(),
        "no CHAN_OPEN was sent for a ring that was not made"
    );
}

/// Between holders: the call is refused `NotReady` and nothing is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn emit_between_holders_is_not_ready_and_opens_no_channel() {
    let (node, app, heap, host) = fake_node().await;
    app.link.close(CloseWhy::Normal);
    tokio::time::timeout(Duration::from_secs(2), node.lost())
        .await
        .unwrap();
    let err = heap
        .emit(&n("/m"), Bytes::from_static(b"x"), EmitOptions::reliable())
        .await
        .unwrap_err();
    assert!(matches!(err, EmitError::NotReady { .. }), "{err:?}");
    assert_eq!(
        host.delegated_calls.load(Ordering::SeqCst),
        0,
        "no ring was made"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restarted_holder_reusing_slot_1_replaces_the_session_at_a_remote_stock_receiver() {
    let f = flow().await;
    let (_old_app, heap) = f.app("app").await;
    let prompt = || GetOptions {
        kept: false,
        trust: Trust::Prompt,
        ..GetOptions::default()
    };
    let mut items = f.carol(prompt());
    heap.emit(
        &n("/first"),
        Bytes::from_static(b"zero"),
        options(ChannelMode::Latest),
    )
    .await
    .expect("the first emission opens the channel");
    let first = f
        .rig
        .carol()
        .ask_channel_in(&space(), f.rig.bob().name(), ChannelMode::Latest)
        .await
        .expect("the holder answers");
    assert_eq!(first.slot, 1);
    heap.emit(
        &n("/x"),
        Bytes::from_static(b"before"),
        options(ChannelMode::Latest),
    )
    .await
    .unwrap();
    assert_eq!(item(&mut items).await.bytes, Bytes::from_static(b"before"));

    // The holder's process dies and a new one of the same device starts: it has no channel
    // and no slot of the old, so the app's next channel is slot 1 again, under a new id.
    let Flow {
        mut rig,
        host,
        holder,
    } = f;
    drop((host, holder));
    rig.restart(1).await;
    let g = flow_over(rig).await;
    let (_new_app, heap) = g.app("app").await;
    heap.emit(
        &n("/first"),
        Bytes::from_static(b"zero"),
        options(ChannelMode::Latest),
    )
    .await
    .expect("the new holder issues a channel");
    let second = g
        .rig
        .carol()
        .ask_channel_in(&space(), g.rig.bob().name(), ChannelMode::Latest)
        .await
        .expect("the new holder answers");
    assert_eq!(second.slot, 1, "slot 1 again");
    assert_ne!(
        second.channel, first.channel,
        "a channel of the new process"
    );
    heap.emit(
        &n("/x"),
        Bytes::from_static(b"after"),
        options(ChannelMode::Latest),
    )
    .await
    .unwrap();
    // The receiver's one `get` is told what the new channel brings, and the old session is
    // gone: the same (device, mode, slot) is one session.
    loop {
        let got = item(&mut items).await;
        if got.bytes == Bytes::from_static(b"after") {
            assert!(
                matches!(&got.kind, Kind::Emitted(e) if e.slot == 1),
                "{got:?}"
            );
            break;
        }
    }
    assert!(
        g.rig
            .carol()
            .inner
            .chan
            .sessions
            .get(first.channel)
            .is_none(),
        "the dead process's session for slot 1 was replaced"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rate_refusal_that_asks_for_longer_than_the_deadline_is_given_up_not_waited_for() {
    let f = fake(false, 20).await;
    let first = refuse_first(&f, CkptReason::Rate, Some(10_000)).await;
    eventually("the writer gave the range up", || {
        f.stats().ckpt_deadline.load(Ordering::Acquire) == 1
    })
    .await;
    assert_eq!(f.stats().ckpt_rate_waits.load(Ordering::Acquire), 0);
    // The next period asks again, as a new request, and the channel goes on.
    let again = f.ckpt().await;
    assert_ne!(first.req, again.req);
    assert_eq!(f.node.shared().chan.open_count(), 1);
}

//! Stage 4 in the heap: nodes on one real forwarder whose side table routes their channel frames
//! (docs/specs/channel.md, The forwarder's side table): the session Data carries the route label,
//! frames leave through the sender's app face and come back through the receivers', a receiver
//! keeps and ends its route, a path that does not carry frames is told, a forged frame bars its
//! link.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use ndn_app::{AppError, Connection, EngineAppExt, LpInfo};
use ndn_engine::side::SideId;
use ndn_engine::{EngineBuilder, ForwarderEngine};
use ndn_foundation_types::Name;
use ndn_packet::lp::{LpHeaders, LpPacket, encode_lp_with_headers, is_lp_packet};
use ndn_runtime::{BoxFuture, Instant as RtInstant, Now, Runtime, Sleep, Spawn, TokioRuntime};
use ndn_transport::side_header::{SideHeader, SideKind};
use ndn_transport::{FaceId, SideClass, SideRefused};
use tokio_util::sync::CancellationToken;

use super::carrier::{Carrier, CarrierRefused};
use super::items::Items;
use super::route::{
    ConnectionCarrier, DATAGRAM_FRAME_MAX, DatagramSize, NO_PATH_AFTER, ROUTE_WAIT, Routes,
};
use super::rx_tests::eventually;
use super::standing::{Who, gate};
use super::verbs::{EmitOptions, GetNotice, GetOptions, Got, LiveEnd, Select};
use crate::error::NextStep;
use crate::fold::Readers;
use crate::node::tests::{Dev, cfg, space, world};
use crate::node::{Config, Node, Transport};
use crate::rt::Instant;
use crate::space::{MembersChange, Share};
use crate::test_kit::n;

/// An engine clock that a test moves: real time plus an offset.
#[derive(Default)]
pub(crate) struct Offset(AtomicU64);

impl Spawn for Offset {
    fn spawn(&self, fut: BoxFuture) {
        TokioRuntime.spawn(fut);
    }
}
impl Sleep for Offset {
    fn sleep(&self, dur: Duration) -> BoxFuture {
        TokioRuntime.sleep(dur)
    }
}
impl Now for Offset {
    /// The monotonic clock moves with the offset, as the wall clock does: the forwarder's
    /// side table runs on it, not on the wall clock.
    fn now(&self) -> RtInstant {
        TokioRuntime.now() + Duration::from_nanos(self.0.load(Ordering::Relaxed))
    }
    fn unix_nanos(&self) -> u64 {
        TokioRuntime.unix_nanos() + self.0.load(Ordering::Relaxed)
    }
}
impl Runtime for Offset {}

/// A node's connection, with switches: it strips the route label off what it sends (the
/// forwarder between that predates the header), cuts every side frame (a receiver that cannot or
/// will not send `Keep` or `Unsub`), carries no side frames at all, or says that its own face
/// (`no_stream_here`) or the first hop toward each receiver (`no_stream_hop`) has no stream.
pub(crate) struct Switch {
    inner: Arc<dyn Connection>,
    strip: AtomicBool,
    cut: AtomicBool,
    no_side: AtomicBool,
    pub(crate) no_stream_hop: AtomicBool,
    no_stream_here: AtomicBool,
}

impl Switch {
    fn new(inner: Arc<dyn Connection>) -> Arc<Switch> {
        Arc::new(Switch {
            inner,
            strip: AtomicBool::new(false),
            cut: AtomicBool::new(false),
            no_side: AtomicBool::new(false),
            no_stream_hop: AtomicBool::new(false),
            no_stream_here: AtomicBool::new(false),
        })
    }
}

/// `wire` without a route label, as a forwarder that predates the header passes it on.
fn without_route(wire: Bytes) -> Bytes {
    if is_lp_packet(&wire)
        && let Ok(lp) = LpPacket::decode(wire.clone())
        && lp.side_route.is_some()
        && let Some(fragment) = lp.fragment
    {
        return encode_lp_with_headers(
            &fragment,
            &LpHeaders {
                cache_policy: Some(ndn_packet::CachePolicyType::NoCache),
                ..LpHeaders::default()
            },
        );
    }
    wire
}

#[async_trait]
impl Connection for Switch {
    async fn send(&self, wire: Bytes) -> Result<(), AppError> {
        let wire = if self.strip.load(Ordering::SeqCst) {
            without_route(wire)
        } else {
            wire
        };
        self.inner.send(wire).await
    }
    async fn recv(&self) -> Option<Bytes> {
        self.inner.recv().await
    }
    async fn recv_with_meta(&self) -> Option<(Bytes, LpInfo)> {
        self.inner.recv_with_meta().await
    }
    async fn register_prefix(&self, prefix: &Name) -> Result<(), AppError> {
        self.inner.register_prefix(prefix).await
    }
    fn side_frame_max(&self) -> usize {
        if self.no_side.load(Ordering::SeqCst) {
            0
        } else {
            self.inner.side_frame_max()
        }
    }
    async fn send_side(&self, frame: Bytes, class: SideClass) -> Result<(), AppError> {
        if self.cut.load(Ordering::SeqCst) {
            return Err(AppError::Closed);
        }
        self.inner.send_side(frame, class).await
    }
    fn try_send_side(&self, frame: Bytes, class: SideClass) -> Result<(), SideRefused> {
        if self.cut.load(Ordering::SeqCst) {
            return Err(SideRefused::Closed);
        }
        self.inner.try_send_side(frame, class)
    }
    async fn side_ready(&self) {
        self.inner.side_ready().await;
    }
    async fn recv_side(&self) -> Option<(Bytes, FaceId)> {
        self.inner.recv_side().await
    }
    async fn side_quarantine(&self, face: FaceId) -> Result<Duration, AppError> {
        self.inner.side_quarantine(face).await
    }
    /// What the engine's faces say, unless `no_stream_hop` says the first hop toward every
    /// receiver is an Ethernet segment: datagrams only.
    fn side_carries(&self, face: FaceId, class: SideClass) -> bool {
        if class == SideClass::Stream && self.no_stream_hop.load(Ordering::SeqCst) {
            return false;
        }
        self.inner.side_carries(face, class)
    }
    /// What this connection's own face says, unless `no_stream_here` says it has none.
    fn side_carries_here(&self, class: SideClass) -> bool {
        if class == SideClass::Stream && self.no_stream_here.load(Ordering::SeqCst) {
            return false;
        }
        self.inner.side_carries_here(class)
    }
    /// What the engine's side table says of the sinks of the channel's route.
    fn side_sink_limit(&self, channel: u64) -> Option<usize> {
        self.inner.side_sink_limit(channel)
    }
}

fn fast() -> Config {
    let mut c = cfg();
    c.settle = Duration::from_secs(3);
    c.svs.jitter_ms = 20;
    c.svs.suppression_period = Duration::from_millis(30);
    c.svs.sync_interval = Duration::from_secs(1);
    c
}

// `devs`, `stops` and `attach` serve `restart`, which the attach tests use.
#[cfg_attr(not(feature = "attach"), allow(dead_code))]
pub(crate) struct Rig {
    pub(crate) engine: ForwarderEngine,
    pub(crate) offset: Arc<Offset>,
    pub(crate) nodes: Vec<Node>,
    pub(crate) links: Vec<Arc<Switch>>,
    cancel: CancellationToken,
    devs: Vec<Dev>,
    /// Each node's own stop: cancelling it removes the node's faces from the engine.
    stops: Vec<CancellationToken>,
    attach: bool,
}

/// Start `dev`'s node on `engine`, its forwarder attached if `attach`; its faces end with the
/// returned token.
async fn start_node(
    engine: &ForwarderEngine,
    cancel: &CancellationToken,
    dev: &Dev,
    attach: bool,
) -> (Node, Arc<Switch>, CancellationToken) {
    let stop = cancel.child_token();
    let sync = engine.app_face(stop.child_token()).connection;
    let link = Switch::new(engine.app_face(stop.child_token()).connection);
    let node = Node::start(
        Transport {
            node: ndn_app::Node::from_connection(Arc::clone(&link) as Arc<dyn Connection>),
            sync,
        },
        dev.name.clone(),
        Arc::clone(&dev.keys),
        Arc::clone(&dev.validator),
        Arc::clone(&dev.store),
        fast(),
    )
    .await
    .expect("the node starts");
    if attach {
        node.attach_forwarder()
            .expect("the engine's face carries channel frames");
    }
    (node, link, stop)
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl Rig {
    /// Node `i` dies and a new process of the same device starts: the same keys and store, none
    /// of the old node's channels, slots or sessions, and new faces.
    #[cfg(feature = "attach")]
    pub(crate) async fn restart(&mut self, i: usize) {
        self.nodes[i].shutdown();
        self.stops[i].cancel();
        let (node, link, stop) =
            start_node(&self.engine, &self.cancel, &self.devs[i], self.attach).await;
        self.nodes[i] = node;
        self.links[i] = link;
        self.stops[i] = stop;
        eventually("the new node holds the space", || ready(&self.nodes[i])).await;
    }

    pub(crate) fn alice(&self) -> &Node {
        &self.nodes[0]
    }
    pub(crate) fn bob(&self) -> &Node {
        &self.nodes[1]
    }
    pub(crate) fn carol(&self) -> &Node {
        &self.nodes[2]
    }
    pub(crate) fn dave(&self) -> &Node {
        &self.nodes[3]
    }
    /// Move the engine's clock on by `by`.
    pub(super) fn advance(&self, by: Duration) {
        self.offset
            .0
            .fetch_add(by.as_nanos() as u64, Ordering::SeqCst);
    }
    pub(super) fn sinks(&self, channel: u64) -> usize {
        self.engine.side().sinks(SideId(channel))
    }
}

/// Alice (the owner), bob (the writer), carol and dave (readers) on one engine; every node's
/// forwarder attached if `attach`.
pub(crate) async fn rig(attach: bool) -> Rig {
    let devs: Vec<Dev> = world(&[
        "/alice/laptop",
        "/bob/phone",
        "/carol/tablet",
        "/dave/watch",
    ])
    .await;
    let offset = Arc::new(Offset::default());
    let (engine, shutdown) = EngineBuilder::new(Default::default())
        .runtime(Arc::clone(&offset) as Arc<dyn Runtime>)
        .build()
        .await
        .expect("an engine");
    shutdown.detach();
    for dev in &devs {
        let ns = Name::from_components(dev.name.components()[..1].iter().cloned());
        ndn_namespace::sync_group::carry(&engine, &ns);
    }
    let cancel = CancellationToken::new();
    let (mut nodes, mut links, mut stops) = (Vec::new(), Vec::new(), Vec::new());
    for dev in &devs {
        let (node, link, stop) = start_node(&engine, &cancel, dev, attach).await;
        nodes.push(node);
        links.push(link);
        stops.push(stop);
    }
    let rig = Rig {
        engine,
        offset,
        nodes,
        links,
        cancel,
        devs,
        stops,
        attach,
    };
    shared(&rig).await;
    // Bob is a writer the record holds no entry of, and his announce makes a listening member ask
    // him (channel.md 9). These cases count the asks, routes and frames of the asks they make,
    // so bob's maintenance pass, which announces, does not run; a case that wants the announce
    // sends it (`chan_announce`).
    rig.bob()
        .inner
        .chan
        .tick_paused
        .store(true, std::sync::atomic::Ordering::SeqCst);
    rig
}

fn ready(node: &Node) -> bool {
    node.inner.space_of(&space()).is_some_and(|held| {
        let log = held.log.lock();
        gate(&log, &node.inner.judge, Who::Listed, "test").is_ok()
            && (!log.sealed() || log.fold.in_force().is_some())
    })
}

/// A sealed space owned by alice, written by bob, read by carol and dave.
async fn shared(rig: &Rig) {
    let share = Share {
        readers: Readers::Persons(vec![n("/bob"), n("/carol"), n("/dave")]),
        writers: vec![n("/bob")],
    };
    rig.alice().create(&space(), share).await.unwrap();
    for node in &rig.nodes[1..] {
        node.open(&space()).await.unwrap();
    }
    eventually("the nodes hold the record", || {
        rig.nodes
            .iter()
            .filter(|n| n.space(&space()).is_some())
            .all(ready)
    })
    .await;
}

pub(crate) fn live(node: &Node) -> Items {
    node.space(&space())
        .unwrap()
        .get(
            Select::Prefix(Name::root()),
            GetOptions {
                kept: false,
                ..GetOptions::default()
            },
        )
        .expect("a member")
}

pub(crate) async fn next(items: &mut Items) -> Result<Got, GetNotice> {
    tokio::time::timeout(Duration::from_secs(10), items.next())
        .await
        .expect("an item within 10 s")
        .expect("the stream is open")
}

pub(super) async fn emit(node: &Node, path: &str, bytes: &'static [u8]) {
    node.space(&space())
        .unwrap()
        .emit(&n(path), Bytes::from_static(bytes), EmitOptions::latest())
        .await
        .expect("bob is a writer");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_data_reaches_the_receiver_with_its_route_and_frames_then_flow_through_the_forwarder()
 {
    let rig = rig(true).await;
    let mut items = live(rig.carol());
    let info = rig
        .carol()
        .ask_channel(&space(), rig.bob().name())
        .await
        .expect("bob answers");

    // The Data that answered carried the label: the engine holds the route, and carol's app face
    // is its one sink.
    assert_eq!(rig.sinks(info.channel), 1);
    let routes = rig.engine.side().list();
    let route = routes
        .iter()
        .find(|r| r.id == info.channel)
        .expect("the route");
    assert_eq!(route.sinks.len(), 1);

    // `HELLO` came down the stream through the forwarder: the path works. (It is held back at the
    // sender until carol's first `Keep` came back through every hop, so it cannot overtake the
    // Data that installs the route.)
    eventually("HELLO", || items.hello_seen()).await;
    // A pass after the `HELLO` says nothing of a path.
    rig.carol()
        .inner
        .chan_route_tick(Instant::now() + 3 * NO_PATH_AFTER);
    assert!(
        tokio::time::timeout(Duration::from_millis(300), items.next())
            .await
            .is_err(),
        "a path that works is no `NoPath`"
    );

    emit(rig.bob(), "/a", b"x").await;
    let got = next(&mut items).await.expect("an item");
    assert_eq!(got.path.to_string(), "/a");
    assert_eq!(&got.bytes[..], b"x");
    assert_eq!(&got.author.writer, rig.bob().name());
    assert!(
        rig.engine.side().stats().frames_out >= 2,
        "HELLO and the emission"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_receivers_on_one_forwarder_each_get_the_frame_and_the_sender_sent_one_frame() {
    let rig = rig(true).await;
    let (mut carol, mut dave) = (live(rig.carol()), live(rig.dave()));
    let info = rig
        .carol()
        .ask_channel(&space(), rig.bob().name())
        .await
        .unwrap();
    let again = rig
        .dave()
        .ask_channel(&space(), rig.bob().name())
        .await
        .unwrap();
    assert_eq!(info.channel, again.channel, "one channel, two receivers");
    assert_eq!(rig.sinks(info.channel), 2);
    eventually("HELLO at both", || carol.hello_seen() && dave.hello_seen()).await;

    let tx = &rig.bob().inner.chan.tx.stats;
    let sent = tx.datagram_frames.get();
    let before = rig.engine.side().stats();
    let (out, frames_in) = (before.frames_out, before.frames_in);
    emit(rig.bob(), "/a", b"once").await;
    for items in [&mut carol, &mut dave] {
        let got = next(items).await.expect("an item");
        assert_eq!(&got.bytes[..], b"once");
    }
    assert_eq!(
        tx.datagram_frames.get() - sent,
        1,
        "the sender handed its forwarder one frame, not one per receiver"
    );
    // The forwarder copied every frame that came in (the emission, and the checkpoint that follows
    // it) to each of the two sinks, and to nothing else.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let stats = rig.engine.side().stats();
    let came_in = stats.frames_in - frames_in;
    assert!(came_in >= 1);
    assert_eq!(stats.frames_out - out, 2 * came_in);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropping_items_sends_unsub_and_the_route_goes() {
    let rig = rig(true).await;
    let items = live(rig.carol());
    let info = rig
        .carol()
        .ask_channel(&space(), rig.bob().name())
        .await
        .unwrap();
    assert_eq!(rig.sinks(info.channel), 1);
    assert!(rig.carol().inner.chan.sessions.get(info.channel).is_some());

    drop(items);
    eventually("the route is gone", || rig.sinks(info.channel) == 0).await;
    assert!(
        rig.carol().inner.chan.sessions.get(info.channel).is_none(),
        "the session lapsed with its last taker"
    );
    assert_eq!(
        rig.carol().inner.chan.route.unsubs.get(),
        1,
        "one Unsub, once"
    );
    let stats = rig.engine.side().stats();
    assert_eq!(stats.unsubs, 1);
    assert_eq!(stats.sinks_lapsed, 0, "it did not wait for the ttl");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn keep_refreshes_the_route_past_its_ttl() {
    let rig = rig(true).await;
    let items = live(rig.carol());
    let info = rig
        .carol()
        .ask_channel(&space(), rig.bob().name())
        .await
        .unwrap();
    eventually("HELLO", || items.hello_seen()).await;
    let carol = &rig.carol().inner;
    // Only this test's passes move the maintenance.
    carol.chan.tick_paused.store(true, Ordering::SeqCst);
    let kept = rig.engine.side().stats().keeps;
    assert!(kept >= 1, "the first Keep went out at install");

    // 5 s on: no Keep is due (every 10 s), so none is sent.
    rig.advance(Duration::from_secs(5));
    carol.chan_route_tick(Instant::now() + Duration::from_secs(5));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(rig.engine.side().stats().keeps, kept);

    // 25 s on: a Keep is due, the forwarder refreshes the sink to 25 s + the 30 s ttl.
    rig.advance(Duration::from_secs(20));
    carol.chan_route_tick(Instant::now() + Duration::from_secs(25));
    eventually("the Keep reached the forwarder", || {
        rig.engine.side().stats().keeps > kept
    })
    .await;

    // 40 s on is past the ttl of the first Keep (30 s): the sink stands because of the second.
    rig.advance(Duration::from_secs(15));
    rig.engine.side().sweep(rig.engine.side().now());
    assert_eq!(rig.sinks(info.channel), 1, "kept past its ttl");

    // No more Keeps: 31 s after the last one the sink lapses and the route goes with it.
    rig.advance(Duration::from_secs(31));
    rig.engine.side().sweep(rig.engine.side().now());
    assert_eq!(rig.sinks(info.channel), 0, "lapsed without a Keep");
    assert!(rig.engine.side().stats().sinks_lapsed >= 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forwarder_without_the_header_leaves_no_path_and_the_receiver_says_which_next_step() {
    let rig = rig(true).await;
    // Bob's Data reaches the forwarders without the label, as it does past one that predates it.
    rig.links[1].strip.store(true, Ordering::SeqCst);
    let mut items = live(rig.carol());
    let info = rig
        .carol()
        .ask_channel(&space(), rig.bob().name())
        .await
        .unwrap();
    assert_eq!(rig.sinks(info.channel), 0, "nothing installed the route");
    rig.carol()
        .inner
        .chan
        .tick_paused
        .store(true, Ordering::SeqCst);

    // Before 2 s it is early, not a missing path.
    rig.carol()
        .inner
        .chan_route_tick(Instant::now() + NO_PATH_AFTER / 2);
    assert!(
        tokio::time::timeout(Duration::from_millis(200), items.next())
            .await
            .is_err()
    );
    // Past 2 s with no `HELLO`: the `Items` is told, with the step.
    rig.carol()
        .inner
        .chan_route_tick(Instant::now() + NO_PATH_AFTER + Duration::from_millis(50));
    let GetNotice::LiveEnded(end) = next(&mut items).await.unwrap_err() else {
        panic!("a notice");
    };
    let LiveEnd::NoPath { why } = &end else {
        panic!("{end:?}");
    };
    assert!(
        why.contains("a forwarder between you and the sender does not carry channel frames")
            && why.contains("update it"),
        "the text must name the forwarder that predates the label and say to update it: {why}"
    );
    assert!(
        why.contains("first Keep") && why.contains("lost or held up") && why.contains("ask again"),
        "a lost or delayed first Keep also ends in NoPath: the text must say so and to ask \
         again: {why}"
    );
    assert_eq!(end.next(), NextStep::FixLocal);
    assert!(!items.hello_seen());
    // Said once.
    rig.carol()
        .inner
        .chan_route_tick(Instant::now() + 2 * NO_PATH_AFTER);
    assert!(
        tokio::time::timeout(Duration::from_millis(200), items.next())
            .await
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_receivers_keeps_stop_and_its_route_lapses() {
    let rig = rig(true).await;
    let items = live(rig.carol());
    let info = rig
        .carol()
        .ask_channel(&space(), rig.bob().name())
        .await
        .unwrap();
    eventually("HELLO", || items.hello_seen()).await;
    assert_eq!(rig.sinks(info.channel), 1);
    // Carol sends nothing from here on: she is the member who cannot, or will not, say `Unsub`.
    rig.links[2].cut.store(true, Ordering::SeqCst);

    rig.alice()
        .space(&space())
        .unwrap()
        .change(MembersChange {
            remove: vec![n("/carol")],
            ..MembersChange::default()
        })
        .await
        .unwrap();
    eventually("carol's node drops the session", || {
        rig.carol().inner.chan.sessions.get(info.channel).is_none()
    })
    .await;

    // A pass long after: nothing is held, so no `Keep` is made (`keeps` counts those sent).
    let sent = rig.carol().inner.chan.route.keeps.get();
    rig.carol()
        .inner
        .chan
        .tick_paused
        .store(true, Ordering::SeqCst);
    rig.carol()
        .inner
        .chan_route_tick(Instant::now() + Duration::from_secs(25));
    assert_eq!(
        rig.carol().inner.chan.route.keeps.get(),
        sent,
        "no Keep after the removal"
    );
    // And the route lapses at its ttl.
    rig.advance(Duration::from_secs(31));
    rig.engine.side().sweep(rig.engine.side().now());
    assert_eq!(rig.sinks(info.channel), 0);
    assert!(rig.engine.side().stats().sinks_lapsed >= 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bar_call_reaches_the_forwarders_side_table() {
    let rig = rig(true).await;
    let bar = rig
        .carol()
        .inner
        .chan
        .bar
        .get()
        .expect("attaching the forwarder attached the bar");
    let side = rig.engine.side();
    let link = FaceId(4_242);
    // The link is a face the engine holds: a bar of an id it does not hold is refused.
    let (link_face, _link_handle) = ndn_face_local::InProcFace::new(link, 1);
    rig.engine.add_face(link_face, CancellationToken::new());
    assert!(!side.is_quarantined(link, side.now()));
    bar.bar(link.0);
    eventually("the face is barred", || {
        side.is_quarantined(link, side.now())
    })
    .await;
    // A bar asked for while one is live changes nothing; once it ended the next one doubles:
    // the table's doubling, twice as long on the same face.
    assert!(side.bar(link, side.now()) <= Duration::from_secs(60));
    side.lift(link);
    assert_eq!(side.bar(link, side.now()), Duration::from_secs(120));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_that_carries_no_side_frames_is_refused_with_the_next_step() {
    let rig = rig(false).await;
    rig.links[2].no_side.store(true, Ordering::SeqCst);
    let refused = rig.carol().attach_forwarder().unwrap_err();
    let text = refused.to_string();
    assert!(
        text.contains("carries no channel frames") && text.contains("app_face"),
        "{text}"
    );
    // Nothing was attached: no carrier, no bar.
    assert!(rig.carol().inner.chan.bar.get().is_none());
    assert!(rig.carol().inner.chan.tx.carrier.get().is_none());
}

/// A connection that records what it is given, for the carrier on its own.
struct Rec {
    sent: parking_lot::Mutex<Vec<Bytes>>,
}

#[async_trait]
impl Connection for Rec {
    async fn send(&self, _wire: Bytes) -> Result<(), AppError> {
        Ok(())
    }
    async fn recv(&self) -> Option<Bytes> {
        None
    }
    async fn register_prefix(&self, _prefix: &Name) -> Result<(), AppError> {
        Ok(())
    }
    fn side_frame_max(&self) -> usize {
        100_000
    }
    async fn send_side(&self, frame: Bytes, _class: SideClass) -> Result<(), AppError> {
        self.sent.lock().push(frame);
        Ok(())
    }
}

fn frame_of(id: u64) -> Bytes {
    let mut v = SideHeader::new(SideClass::Stream, SideKind::Data, id)
        .unwrap()
        .encode()
        .to_vec();
    v.resize(64, 0);
    Bytes::from(v)
}

#[tokio::test(start_paused = true)]
async fn a_stream_frame_waits_for_the_first_keep_and_a_channel_that_got_none_sends_none() {
    let conn = Arc::new(Rec {
        sent: Default::default(),
    });
    let routes = Arc::new(Routes::default());
    let carrier = Arc::new(ConnectionCarrier::new(
        Arc::clone(&conn) as Arc<dyn Connection>,
        Arc::clone(&routes),
        DatagramSize::Live,
    ));

    // A `Keep` for channel 7 arrives while the first frame waits: the frame goes.
    let waiting = tokio::spawn({
        let carrier = Arc::clone(&carrier);
        async move { carrier.send_stream(frame_of(7)).await }
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(conn.sent.lock().is_empty(), "held until a Keep");
    routes.note_keep(7);
    waiting.await.unwrap().unwrap();
    assert_eq!(conn.sent.lock().len(), 1);
    carrier.send_stream(frame_of(7)).await.unwrap();
    assert_eq!(
        conn.sent.lock().len(),
        2,
        "later frames of a kept channel go at once"
    );

    // Channel 8 never gets one: the first frame waits `ROUTE_WAIT`, is dropped and counted, and
    // the next is dropped without waiting.
    let started = tokio::time::Instant::now();
    carrier.send_stream(frame_of(8)).await.unwrap();
    assert!(started.elapsed() >= ROUTE_WAIT);
    carrier.send_stream(frame_of(8)).await.unwrap();
    assert!(started.elapsed() < ROUTE_WAIT + Duration::from_millis(10));
    assert_eq!(conn.sent.lock().len(), 2, "nothing was sent for channel 8");
    assert_eq!(routes.unrouted.get(), 2);
    // A Keep that comes later opens it.
    routes.note_keep(8);
    carrier.send_stream(frame_of(8)).await.unwrap();
    assert_eq!(conn.sent.lock().len(), 3);
}

/// Two receivers judged in at once are each waited for: the first one's `Keep` says nothing of the
/// other's way, and what greets the other would be lost on it.
#[tokio::test(start_paused = true)]
async fn each_receiver_judged_in_at_once_is_waited_for() {
    let conn = Arc::new(Rec {
        sent: Default::default(),
    });
    let routes = Arc::new(Routes::default());
    let carrier = Arc::new(ConnectionCarrier::new(
        Arc::clone(&conn) as Arc<dyn Connection>,
        Arc::clone(&routes),
        DatagramSize::Live,
    ));
    carrier.receiver_added(7);
    carrier.receiver_added(7);
    routes.note_keep(7);
    let greets = tokio::spawn({
        let carrier = Arc::clone(&carrier);
        async move { carrier.send_stream(frame_of(7)).await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        conn.sent.lock().is_empty(),
        "sent before the second has a way"
    );
    routes.note_keep(7);
    greets.await.unwrap().unwrap();
    assert_eq!(conn.sent.lock().len(), 1);

    // One whose `Keep` never comes holds the others up for `ROUTE_WAIT`, once.
    carrier.receiver_added(7);
    carrier.receiver_added(7);
    routes.note_keep(7);
    let began = tokio::time::Instant::now();
    carrier.send_stream(frame_of(7)).await.unwrap();
    carrier.send_stream(frame_of(7)).await.unwrap();
    assert!(began.elapsed() >= ROUTE_WAIT);
    assert!(began.elapsed() < ROUTE_WAIT + Duration::from_millis(10));
    assert_eq!(conn.sent.lock().len(), 3);
}

/// A connection whose own face takes 100,000 octets and whose forwarder says, as a test moves it,
/// what the sinks of a channel's route take.
struct Sinks {
    sink: std::sync::atomic::AtomicUsize,
}

#[async_trait]
impl Connection for Sinks {
    async fn send(&self, _wire: Bytes) -> Result<(), AppError> {
        Ok(())
    }
    async fn recv(&self) -> Option<Bytes> {
        None
    }
    async fn register_prefix(&self, _prefix: &Name) -> Result<(), AppError> {
        Ok(())
    }
    fn side_frame_max(&self) -> usize {
        100_000
    }
    /// 0: the forwarder cannot say.
    fn side_sink_limit(&self, _channel: u64) -> Option<usize> {
        match self.sink.load(Ordering::SeqCst) {
            0 => None,
            n => Some(n),
        }
    }
}

/// A forwarder-attached node's datagram limit for a channel is the live limit of the route's sinks
/// (read at every call, so a limit that moves is followed at once), never over its own face's or
/// the host's; where the sinks' limit is unknown it is `DATAGRAM_FRAME_MAX`, or the host's figure.
#[test]
fn the_carrier_follows_the_live_limit_of_the_sinks_and_never_exceeds_it() {
    let conn = Arc::new(Sinks {
        sink: Default::default(),
    });
    let live = ConnectionCarrier::new(
        Arc::clone(&conn) as Arc<dyn Connection>,
        Arc::new(Routes::default()),
        DatagramSize::Live,
    );
    let host = ConnectionCarrier::new(
        Arc::clone(&conn) as Arc<dyn Connection>,
        Arc::new(Routes::default()),
        DatagramSize::Host(1_500),
    );
    let set = |n: usize| conn.sink.store(n, Ordering::SeqCst);

    // The forwarder cannot say (a socket to a daemon, a route with no sink yet).
    assert_eq!(live.datagram_max_for(7), DATAGRAM_FRAME_MAX);
    assert_eq!(host.datagram_max_for(7), 1_500, "the host's figure");
    // A link of 8,962: what it takes, to the octet, and a limit that moves is followed at once.
    set(8_962);
    assert_eq!(live.datagram_max_for(7), 8_962);
    assert_eq!(host.datagram_max_for(7), 1_500, "the host's ceiling");
    set(1_300);
    assert_eq!(live.datagram_max_for(7), 1_300);
    assert_eq!(host.datagram_max_for(7), 1_300, "the sinks can lower it");
    set(8_962);
    assert_eq!(live.datagram_max_for(7), 8_962, "and raise it again");
    // Sinks that take more than the node's own face: the face's.
    set(1_000_000);
    assert_eq!(live.datagram_max_for(7), 100_000);
}

/// A sink that takes next to nothing (a QUIC peer that declares a tiny datagram size, a face that
/// is no datagram link) refuses its own copy of a frame; it does not make every other sink's
/// frames small. No sink takes less than 1,150 octets into the node's limit (a QUIC datagram at
/// the smallest path of 1,200 octets, less a header with the longest connection id, the tag and
/// the frame's own header, is 1,156).
#[test]
fn one_sink_that_takes_next_to_nothing_does_not_shrink_the_frames_of_the_others() {
    let conn = Arc::new(Sinks {
        sink: Default::default(),
    });
    let live = ConnectionCarrier::new(
        Arc::clone(&conn) as Arc<dyn Connection>,
        Arc::new(Routes::default()),
        DatagramSize::Live,
    );
    let host = |max| {
        ConnectionCarrier::new(
            Arc::clone(&conn) as Arc<dyn Connection>,
            Arc::new(Routes::default()),
            DatagramSize::Host(max),
        )
    };
    conn.sink.store(100, Ordering::SeqCst);
    assert_eq!(live.datagram_max_for(7), 1_150);
    assert_eq!(host(1_500).datagram_max_for(7), 1_150);
    assert_eq!(
        host(1_000).datagram_max_for(7),
        1_000,
        "the host's ceiling stands"
    );
    // A sink at the floor, and one just over it, are taken as they say.
    conn.sink.store(1_150, Ordering::SeqCst);
    assert_eq!(live.datagram_max_for(7), 1_150);
    conn.sink.store(1_151, Ordering::SeqCst);
    assert_eq!(live.datagram_max_for(7), 1_151);
}

#[tokio::test]
async fn the_carrier_says_full_and_calls_back_once_the_face_took_a_frame() {
    use ndn_face_local::InProcFace;
    use ndn_transport::Transport as _;
    let (face, handle) = InProcFace::new(FaceId(9), 1);
    let conn: Arc<dyn Connection> = Arc::new(ndn_app::InProcConnection::new(handle));
    let carrier = ConnectionCarrier::new(conn, Arc::new(Routes::default()), DatagramSize::Live);
    assert_eq!(
        carrier.datagram_max(),
        DATAGRAM_FRAME_MAX,
        "the frame a QUIC datagram takes"
    );
    assert!(carrier.has_stream());
    let marked = |n: u8| {
        let mut v = vec![0u8; 64];
        v[1] = n;
        Bytes::from(v)
    };
    carrier.try_send_datagram(marked(1)).unwrap();
    assert_eq!(
        carrier.try_send_datagram(marked(2)),
        Err(CarrierRefused::Full)
    );
    let called = Arc::new(AtomicBool::new(false));
    carrier.on_ready({
        let called = Arc::clone(&called);
        Box::new(move || called.store(true, Ordering::SeqCst))
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!called.load(Ordering::SeqCst), "no room yet");
    assert_eq!(face.recv_bytes().await.unwrap(), marked(1));
    eventually("the drain was called", || called.load(Ordering::SeqCst)).await;
    carrier.try_send_datagram(marked(2)).unwrap();
}

/// A drain that panics costs that drain and not the lane: the drains behind it in the batch are
/// still called, and one asked for after it is too (the task's flag is not left set for good,
/// which froze every channel of the node whose drain was asked for: its emitters only queue
/// while a drain is asked for).
#[tokio::test]
async fn a_drain_that_panics_does_not_freeze_the_drains_of_the_other_channels() {
    use ndn_face_local::InProcFace;
    let (_face, handle) = InProcFace::new(FaceId(9), 1);
    let conn: Arc<dyn Connection> = Arc::new(ndn_app::InProcConnection::new(handle));
    let carrier = ConnectionCarrier::new(conn, Arc::new(Routes::default()), DatagramSize::Live);
    let flag = || {
        let called = Arc::new(AtomicBool::new(false));
        let set = Arc::clone(&called);
        (called, Box::new(move || set.store(true, Ordering::SeqCst)))
    };
    let (behind, behind_drain) = flag();
    carrier.on_ready(Box::new(|| panic!("a channel's drain broke")));
    carrier.on_ready(behind_drain);
    eventually("the drain behind the one that panicked was called", || {
        behind.load(Ordering::SeqCst)
    })
    .await;
    let (after, after_drain) = flag();
    carrier.on_ready(after_drain);
    eventually("a drain asked for after the panic was called", || {
        after.load(Ordering::SeqCst)
    })
    .await;
}

/// An extension that answers with a route label of its own.
struct Routed {
    node: crate::host::NodeHandle,
}

impl crate::host::Extension for Routed {
    fn keywords(&self) -> &'static [&'static str] {
        &["routed"]
    }

    fn answer<'a>(&'a self, interest: &'a ndn_packet::Interest) -> crate::host::AnswerFuture<'a> {
        Box::pin(async move {
            let wire = self
                .node
                .sign_packet(ndn_packet::encode::DataBuilder::new(
                    (*interest.name).clone(),
                    b"hi",
                ))
                .ok()?;
            Some(crate::host::Answer::routed(wire, 0xABCD, 30))
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_extension_answer_can_carry_a_route_label() {
    let rig = rig(true).await;
    rig.bob()
        .extend(Arc::new(Routed {
            node: rig.bob().handle(),
        }))
        .unwrap();
    let ask = |what: &str| {
        let name = n(what);
        let mut consumer = rig.carol().consumer();
        async move {
            consumer
                .fetch_with(
                    ndn_packet::encode::InterestBuilder::new(name).lifetime(Duration::from_secs(2)),
                )
                .await
        }
    };
    let data = ask("/bob/phone/32=routed/x").await.expect("answered");
    assert_eq!(&data.content().unwrap()[..], b"hi");
    assert_eq!(
        rig.sinks(0xABCD),
        1,
        "the label installed carol's face as a sink"
    );
    assert_eq!(rig.engine.side().list().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_items_made_after_the_last_one_let_go_is_not_told_that_the_session_ended() {
    let rig = rig(true).await;
    let items = live(rig.carol());
    let info = rig
        .carol()
        .ask_channel(&space(), rig.bob().name())
        .await
        .unwrap();
    eventually("HELLO", || items.hello_seen()).await;
    drop(items);
    eventually("the route is gone", || rig.sinks(info.channel) == 0).await;

    // A new `Items` over the same sender: the session it never had ended before it existed, and
    // the maintenance passes that follow (every 250 ms) tell it nothing.
    let mut again = live(rig.carol());
    let told = tokio::time::timeout(Duration::from_millis(900), again.next()).await;
    assert!(
        told.is_err(),
        "a new Items is told of the end of a session it never took: {told:?}"
    );
    // It takes the channel again with a new ask: the sender's HELLO and a frame reach it.
    rig.carol()
        .ask_channel(&space(), rig.bob().name())
        .await
        .unwrap();
    eventually("HELLO again", || again.hello_seen()).await;
    emit(rig.bob(), "/b", b"y").await;
    let got = next(&mut again).await.expect("an item");
    assert_eq!(&got.bytes[..], b"y");
}

/// A receiver whose explicit ask and an announce-driven ask are in flight together makes both
/// as new (neither session is installed when the second decides), and the sender welcomes the
/// first as a fresh device and the second as a claim: each arms the stream's gate, which opens on
/// a `Keep` per welcome. The route is laid by the first answer, so the second finds the session
/// installed and its `Keep` entry standing: it still sends a `Keep` at once, or the sender's
/// stream frames (HELLO again, binds, checkpoints) wait the whole `ROUTE_WAIT` for one that
/// comes only with the next maintenance pass (channel.md 13.12 item 28).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_to_a_second_new_ask_in_flight_sends_its_own_keep_at_once() {
    let rig = rig(true).await;
    let (carol, bob) = (rig.carol(), rig.bob());
    let _items = live(carol);
    let space = space();
    let (first, second) = tokio::join!(
        carol.ask_channel(&space, bob.name()),
        carol.ask_channel(&space, bob.name())
    );
    first.expect("the first ask is answered");
    second.expect("the second ask is answered");
    assert_eq!(
        carol.inner.chan.route.keeps.get(),
        2,
        "each new ask the sender welcomed is followed by a Keep at once"
    );
}

/// An ask of a sender, signed and answered by it, whose answer is not handed to the asker yet: what
/// an ask that is still on its way holds. Returns the ask's name, the answer, the judges'
/// generation read before the ask went out and the ask's ticket.
async fn ask_in_flight<'a>(
    asker: &'a Node,
    sender: &Node,
) -> (Name, ndn_packet::Data, u64, super::sessions::Asking<'a>) {
    use super::answer::ChanAnswer;
    use super::wire::{ChanAsk, ChannelMode, carrier};
    let asking = asker
        .inner
        .chan
        .sessions
        .asking(&space(), ChannelMode::Latest);
    let ask = ChanAsk {
        space: space(),
        prefix: Name::root(),
        mode: ChannelMode::Latest,
        recipient: asker.recipient().public(),
        carriers: vec![carrier::DATAGRAM, carrier::STREAM],
        lifetime: 3600,
        epoch: None,
        since: None,
        slot: None,
        new: false,
        chain: asker.inner.signer_chain(),
    };
    let wire = asker
        .inner
        .sign_ask(sender.name(), &ask.encode().unwrap())
        .unwrap();
    let interest = ndn_packet::Interest::decode(wire).unwrap();
    let generation = asker.inner.judge.generation();
    let ChanAnswer::Session { wire, .. } = sender.inner.chan_answer(&interest, None).await else {
        panic!("a member's ask is answered");
    };
    (
        (*interest.name).clone(),
        ndn_packet::Data::decode(wire).unwrap(),
        generation,
        asking,
    )
}

/// Case B of a receiver that lets the channel go while an ask of it is on its way (the ask an
/// announce started, answered after the test's own): the last `Items` is dropped, a new one is
/// made, and the old ask's answer comes. That answer is for `Items` that are gone and its route
/// is no longer the one the new `Items` will ask for: it installs no session, so the next ask is
/// made as a new one (`ASK_NEW`), the sender sends its `HELLO` again and the new `Items` sees it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_to_an_ask_made_before_the_channel_was_let_go_installs_no_session() {
    use super::wire::ChannelMode;
    let rig = rig(true).await;
    let (carol, bob) = (rig.carol(), rig.bob());
    let items = live(carol);
    let info = carol.ask_channel(&space(), bob.name()).await.unwrap();
    eventually("HELLO", || items.hello_seen()).await;

    // An ask goes out, and is answered, while the session is held.
    let (name, data, generation, asking) = ask_in_flight(carol, bob).await;

    // The last `Items` is dropped (the session and its route go), a new one is made.
    drop(items);
    eventually("the route is gone", || rig.sinks(info.channel) == 0).await;
    let mut again = live(carol);
    let unsubs = carol.inner.chan.route.unsubs.get();

    // The answer of the ask that began before comes now.
    let late = carol
        .inner
        .chan_take_answer(
            &space(),
            bob.name(),
            ChannelMode::Latest,
            None,
            &name,
            data,
            generation,
            &asking,
        )
        .await;
    assert!(
        matches!(late, Err(super::error::ChanError::Superseded { .. })),
        "an answer to an ask made before the channel was let go: {late:?}"
    );
    assert_eq!(
        carol.inner.chan.route.unsubs.get(),
        unsubs + 1,
        "no other ask is on its way: the route the answer laid is given up"
    );
    assert!(
        carol.inner.chan.sessions.get(info.channel).is_none(),
        "the stale answer left a session nobody asked for"
    );

    // The next ask is a new one: HELLO and a frame reach the new `Items`.
    carol.ask_channel(&space(), bob.name()).await.unwrap();
    eventually("HELLO again", || again.hello_seen()).await;
    emit(bob, "/late", b"z").await;
    let got = next(&mut again).await.expect("an item");
    assert_eq!(&got.bytes[..], b"z");
}

/// The other half of that rule, with the other ask held by hand instead of left to an announce's
/// timing: while another ask of the channel is in flight (its answer lays the route again, and an
/// `Unsub` now could take that one), the stale answer is discarded all the same, installs no
/// session, and gives up no route.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_answer_beside_another_ask_in_flight_installs_no_session_and_sends_no_unsub() {
    use super::wire::ChannelMode;
    let rig = rig(true).await;
    let (carol, bob) = (rig.carol(), rig.bob());
    let items = live(carol);
    let info = carol.ask_channel(&space(), bob.name()).await.unwrap();
    eventually("HELLO", || items.hello_seen()).await;
    let (name, data, generation, asking) = ask_in_flight(carol, bob).await;

    drop(items);
    eventually("the route is gone", || rig.sinks(info.channel) == 0).await;
    let _again = live(carol);
    // An ask begun after the release: not stale, and still on its way.
    let other = carol
        .inner
        .chan
        .sessions
        .asking(&space(), ChannelMode::Latest);
    let unsubs = carol.inner.chan.route.unsubs.get();

    let late = carol
        .inner
        .chan_take_answer(
            &space(),
            bob.name(),
            ChannelMode::Latest,
            None,
            &name,
            data,
            generation,
            &asking,
        )
        .await;
    assert!(
        matches!(late, Err(super::error::ChanError::Superseded { .. })),
        "an answer to an ask made before the channel was let go: {late:?}"
    );
    assert_eq!(
        carol.inner.chan.route.unsubs.get(),
        unsubs,
        "another ask is on its way: its answer lays the route again, so none is given up"
    );
    assert!(
        carol.inner.chan.sessions.get(info.channel).is_none(),
        "the stale answer left a session nobody asked for"
    );
    drop(other);
}

/// The first hop toward a receiver is an Ethernet segment: it carries datagrams only. The sender
/// learns that from the forwarder's face when the receiver asks, so a `Reliable` or `Window` ask
/// is refused `NoStream` there (with what to do), instead of being answered and ending in
/// `NoPath` two seconds on, once the hop dropped the stream frames. A `Latest` ask over the same
/// hop is answered with a session that offers no stream: it is sent no `HELLO` and told no
/// `NoPath`, its messages name themselves, and a standing value, which needs the stream, is
/// refused at the emission while that receiver holds the channel.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reliable_ask_over_a_hop_with_no_stream_is_refused_no_stream_and_latest_still_works() {
    use super::error::ChanError;
    use super::verbs::EmitError;
    use super::wire::{ChannelMode, RefusalCode};
    let rig = rig(true).await;
    let (carol, bob) = (rig.carol(), rig.bob());
    rig.links[1].no_stream_hop.store(true, Ordering::SeqCst);

    for mode in [ChannelMode::Reliable, ChannelMode::Window] {
        let refused = carol
            .ask_channel_in(&space(), bob.name(), mode)
            .await
            .expect_err("no stream reaches this receiver");
        let ChanError::Refused { code, text, .. } = &refused else {
            panic!("a signed refusal, not {refused:?}");
        };
        assert_eq!(*code, RefusalCode::NoStream, "{mode:?}");
        assert!(
            text.contains("no ordered stream") && text.contains("Latest") && text.contains("put"),
            "the refusal says why and what to do: {text}"
        );
        assert_eq!(refused.next(), NextStep::FixRequest);
    }
    assert_eq!(
        rig.engine.side().stats().routes,
        0,
        "a refusal lays no route"
    );

    // `Latest` over the same hop is answered, with no stream on offer.
    let mut items = live(carol);
    let info = carol
        .ask_channel(&space(), bob.name())
        .await
        .expect("a Latest ask is answered");
    let session = carol.inner.chan.sessions.get(info.channel).expect("held");
    assert!(!session.offers_stream(), "the session offers no stream");
    assert_eq!(info.checkpoint, None, "no stream, no checkpoints");
    emit(bob, "/a", b"x").await;
    let got = next(&mut items).await.expect("a datagram arrives");
    assert_eq!(
        (got.path.to_string(), &got.bytes[..]),
        ("/a".into(), &b"x"[..])
    );
    assert!(
        !items.hello_seen(),
        "no HELLO is sent over a hop with no stream"
    );
    // Nothing is waited for: a quiet path is no missing path.
    carol
        .inner
        .chan_route_tick(Instant::now() + 3 * NO_PATH_AFTER);
    assert!(
        tokio::time::timeout(Duration::from_millis(300), items.next())
            .await
            .is_err(),
        "a session with no stream is told no `NoPath`"
    );

    // What needs the stream cannot reach this receiver: refused at the emission, with the next
    // step, not sent to be dropped at the hop.
    let standing = EmitOptions::latest().standing(Duration::from_secs(60));
    let refused = bob
        .space(&space())
        .unwrap()
        .emit(&n("/s"), Bytes::from_static(b"v"), standing)
        .await
        .expect_err("a standing value needs the stream");
    assert_eq!(
        refused,
        EmitError::NoStream {
            what: "a standing value"
        }
    );
    assert_eq!(refused.next(), NextStep::FixRequest);
}

/// A node whose own face on its forwarder has no stream says so at the carrier: `Reliable`,
/// `Window` and a standing value are refused `NoStream` at the emission, with no receiver asked
/// yet, and `Latest` goes on working.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn emit_reliable_over_a_face_with_no_stream_is_refused_no_stream_and_latest_still_works() {
    use super::verbs::EmitError;
    let rig = rig(false).await;
    rig.links[1].no_stream_here.store(true, Ordering::SeqCst);
    rig.bob().attach_forwarder().expect("side frames");
    let heap = rig.bob().space(&space()).unwrap();

    let refused = heap
        .emit(&n("/a"), Bytes::from_static(b"x"), EmitOptions::reliable())
        .await
        .expect_err("Reliable needs the stream");
    assert_eq!(refused, EmitError::NoStream { what: "Reliable" });
    assert_eq!(refused.next(), NextStep::FixRequest);
    let said = refused.to_string();
    assert!(
        said.contains("no ordered stream") && said.contains("emit with Mode::Latest, or put"),
        "{said}"
    );
    heap.emit(&n("/a"), Bytes::from_static(b"x"), EmitOptions::latest())
        .await
        .expect("Latest needs no stream");
}

/// A listed receiver that says `ASK_NEW` over and over (each ask signed, 4 a second allowed) is
/// not a new receiver each time: the sender cannot check the claim, and its welcome (`HELLO`,
/// names, standing values, the window's replay) goes to every receiver on the route. One claim a
/// second per channel is welcomed; the others are refused `Busy`, with why and the time to wait,
/// and queue nothing (H1 of the stage 4 and 5 review: every ask used to be a full replay).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burst_of_ask_new_from_a_listed_receiver_is_welcomed_once_and_the_rest_are_told_busy() {
    use super::answer::ChanAnswer;
    use super::verbs::Window;
    use super::wire::{Answer, ChanAsk, ChannelMode, RefusalCode, carrier};
    let rig = rig(true).await;
    let (carol, bob) = (rig.carol(), rig.bob());
    carol
        .ask_channel_in(&space(), bob.name(), ChannelMode::Window)
        .await
        .expect("a first ask is welcomed");
    for i in 0..5u8 {
        bob.space(&space())
            .unwrap()
            .emit(
                &n("/w"),
                Bytes::from(vec![i; 10]),
                EmitOptions::window(Window::DEFAULT),
            )
            .await
            .expect("bob is a writer");
    }
    let tx = &bob.inner.chan.tx.stats;
    let replayed = tx.replayed.get();

    let started = std::time::Instant::now();
    let (mut welcomed, mut busy) = (0, Vec::new());
    for _ in 0..6 {
        let ask = ChanAsk {
            space: space(),
            prefix: Name::root(),
            mode: ChannelMode::Window,
            recipient: carol.recipient().public(),
            carriers: vec![carrier::DATAGRAM, carrier::STREAM],
            lifetime: 3600,
            epoch: None,
            since: None,
            slot: None,
            new: true,
            chain: carol.inner.signer_chain(),
        };
        let wire = carol
            .inner
            .sign_ask(bob.name(), &ask.encode().unwrap())
            .unwrap();
        let interest = ndn_packet::Interest::decode(wire).unwrap();
        match bob.inner.chan_answer(&interest, None).await {
            ChanAnswer::Session { .. } => welcomed += 1,
            ChanAnswer::Data(wire) => {
                let data = ndn_packet::Data::decode(wire).unwrap();
                match Answer::decode(data.content().unwrap().clone()) {
                    Ok(Answer::Refusal(r)) => busy.push(r),
                    other => panic!("a refusal, not {other:?}"),
                }
            }
            other => panic!("a session or a refusal, not {other:?}"),
        }
    }
    // The limiter welcomes at most one claim per second: under load the six asks may straddle a
    // second boundary, so the bound is one plus the whole seconds the burst took.
    let allowed = 1 + started.elapsed().as_secs() as usize;
    assert!(
        (1..=allowed).contains(&welcomed) && welcomed + busy.len() == 6,
        "6 asks that say ASK_NEW in a burst: at most one a second is welcomed (here {welcomed} of \
         at most {allowed}), the rest are refused Busy ({} were)",
        busy.len()
    );
    assert_eq!(
        tx.replayed.get() - replayed,
        5 * welcomed as u64,
        "the window (5 messages) is replayed once for each welcome, not once for each ask"
    );
    for r in &busy {
        assert_eq!(r.code, RefusalCode::Busy);
        assert!(r.retry_ms > 0 && r.retry_ms <= 1000, "{}", r.retry_ms);
        assert!(
            r.text.contains("ask again after") && r.text.contains("hold no session"),
            "the refusal says why and what to do: {}",
            r.text
        );
    }
}

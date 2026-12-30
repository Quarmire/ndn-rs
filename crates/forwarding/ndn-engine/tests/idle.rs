//! A forwarder with nothing to do does not wake, and what it owes later comes at its time all the
//! same: retransmissions, Acks, beacons, the end of a route, of an Interest and of a partial group
//! of fragments. All of it in virtual time, with the engine's sleeps counted.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use ndn_engine::rib::RibRoute;
use ndn_engine::{EngineBuilder, EngineConfig, ForwarderEngine, ShutdownHandle};
use ndn_face_local::{InProcFace, InProcHandle};
use ndn_packet::encode::{InterestBuilder, encode_data_unsigned, encode_interest};
use ndn_packet::fragment::fragment_packet;
use ndn_packet::lp::{LpPacket, extract_acks};
use ndn_packet::{Interest, Name};
use ndn_runtime::{BoxFuture, Instant, Now, Runtime, Sleep, Spawn};
use ndn_transport::reliability::{ReliabilityConfig, RtoStrategy};
use ndn_transport::{ErasedTransport, Face, FaceError, FaceId, FaceKind, LpLinkService, Transport};
use tokio::time::{sleep, timeout};

const APP: FaceId = FaceId(1);
const LINK: FaceId = FaceId(2);
const RTO: Duration = Duration::from_millis(400);
/// The engine's sleeps end on the next millisecond of the paused clock.
const TICK: Duration = Duration::from_millis(2);

/// Tokio's paused time, and which sleeps of the engine ended in it.
#[derive(Default)]
struct Virtual {
    ended: Arc<Mutex<Vec<Duration>>>,
    /// How far the wall clock was set forward (ns).
    stepped: AtomicU64,
}

impl Virtual {
    fn step_wall(&self, by: Duration) {
        self.stepped
            .fetch_add(by.as_nanos() as u64, Ordering::SeqCst);
    }

    /// The sleeps that ended while `during` ran.
    async fn wakes(&self, during: impl Future) -> Vec<Duration> {
        self.ended.lock().unwrap().clear();
        during.await;
        std::mem::take(&mut *self.ended.lock().unwrap())
    }
}

impl Spawn for Virtual {
    fn spawn(&self, fut: BoxFuture) {
        tokio::spawn(fut);
    }
}
impl Sleep for Virtual {
    fn sleep(&self, dur: Duration) -> BoxFuture {
        let ended = Arc::clone(&self.ended);
        Box::pin(async move {
            sleep(dur).await;
            ended.lock().unwrap().push(dur);
        })
    }
}
impl Now for Virtual {
    fn now(&self) -> Instant {
        tokio::time::Instant::now().into_std()
    }
    fn unix_nanos(&self) -> u64 {
        static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        let start = *START.get_or_init(|| self.now());
        let since = self.now().saturating_duration_since(start).as_nanos() as u64;
        1_700_000_000_000_000_000 + since + self.stepped.load(Ordering::SeqCst)
    }
}
impl Runtime for Virtual {}

/// An in-process pipe standing for a link.
struct Link(InProcFace);

impl Transport for Link {
    fn id(&self) -> FaceId {
        Transport::id(&self.0)
    }
    fn kind(&self) -> FaceKind {
        FaceKind::Quic
    }
    async fn recv_bytes(&self) -> Result<Bytes, FaceError> {
        Transport::recv_bytes(&self.0).await
    }
    async fn send_bytes(&self, wire: Bytes) -> Result<(), FaceError> {
        Transport::send_bytes(&self.0, wire).await
    }
}

/// An engine with an application and a link that sends reliably, `/far` routed over the link.
struct Rig {
    time: Arc<Virtual>,
    engine: ForwarderEngine,
    shutdown: ShutdownHandle,
    app: InProcHandle,
    link: InProcHandle,
    service: Arc<LpLinkService>,
}

impl Rig {
    async fn new() -> Rig {
        let time = Arc::new(Virtual::default());
        let (app_face, app) = InProcFace::new(APP, 64);
        let (transport, link) = InProcFace::new(LINK, 64);
        let transport: Arc<dyn ErasedTransport> = Arc::new(Link(transport));
        let service = Arc::new(LpLinkService::with_reliability(ReliabilityConfig {
            rto_strategy: RtoStrategy::Fixed {
                rto_us: RTO.as_micros() as u64,
            },
            max_retries: 1,
            // None is pushed out by the frames of a busy test.
            max_unacked: 1 << 16,
            ..ReliabilityConfig::ethernet()
        }));
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .runtime(Arc::clone(&time) as Arc<dyn Runtime>)
            .face(app_face)
            .face_composed(Face::from_parts(transport, Arc::clone(&service) as _))
            .build()
            .await
            .unwrap();
        engine.fib().add_nexthop(&name("/far"), LINK, 0);
        Rig {
            time,
            engine,
            shutdown,
            app,
            link,
            service,
        }
    }

    async fn ask(&self, name_: &str, lifetime: Duration) {
        let wire = InterestBuilder::new(name(name_)).lifetime(lifetime).build();
        self.app.send(wire).await.unwrap();
    }
}

fn name(uri: &str) -> Name {
    uri.parse().unwrap()
}

/// The next frame at `at` within `within`.
async fn next(at: &InProcHandle, within: Duration) -> Option<Bytes> {
    timeout(within, at.recv()).await.ok().flatten()
}

/// `what` came `after`, to the clock's grain.
fn on_time(what: &str, came: Duration, after: Duration) {
    assert!(
        came >= after && came <= after + TICK,
        "{what} came after {came:?}, not {after:?}"
    );
}

/// What may wake an idle forwarder in a minute: the look for on-demand faces that fell silent.
fn assert_idle(what: &str, wakes: &[Duration]) {
    assert!(wakes.len() <= 2, "{what}: woken after {wakes:?}");
}

#[tokio::test(start_paused = true)]
async fn an_idle_forwarder_does_not_wake() {
    let rig = Rig::new().await;
    let minute = || sleep(Duration::from_secs(60));
    assert_idle("from the start", &rig.time.wakes(minute()).await);

    // Something of everything: an Interest that expires, an Ack owed, a frame resent and given up,
    // a route that ends, a partial group.
    rig.ask("/far/a", Duration::from_secs(2)).await;
    let reliable = LpLinkService::with_reliability(ReliabilityConfig::ethernet());
    let frame = |wire: &Bytes| reliable.reliability_feature().frame(wire, None).remove(0);
    let unrouted = encode_interest(&name("/nowhere"), None);
    rig.link.send(frame(&unrouted)).await.unwrap();
    let part = fragment_packet(&[7; 3000], 1000, 1).remove(0);
    rig.link.send(part).await.unwrap();
    let end = rig.time.now() + Duration::from_secs(5);
    rig.engine.rib().add(&name("/brief"), route(Some(end)));
    sleep(Duration::from_secs(60)).await;
    assert_idle("once all is over", &rig.time.wakes(minute()).await);
    rig.shutdown.shutdown().await;
}

/// A deadline that comes when what it was for is gone or was put off wakes once, and is not kept.
#[tokio::test(start_paused = true)]
async fn a_deadline_with_nothing_left_to_do_wakes_once() {
    let rig = Rig::new().await;
    let secs = Duration::from_secs;
    let peer = LpLinkService::with_reliability(ReliabilityConfig::ethernet());
    let peer = peer.reliability_feature();

    // The Interest is answered and its frame acked before their time.
    rig.ask("/far/a", secs(2)).await;
    let asked = next(&rig.link, TICK).await.expect("asked");
    peer.note_receive(&asked);
    let answer = encode_data_unsigned(&name("/far/a"), b"x");
    let frame = peer.frame(&answer, None).remove(0);
    rig.link.send(frame).await.unwrap();
    next(&rig.app, TICK).await.expect("answered");
    assert_eq!(rig.service.reliability_feature().unacked_count(), 0);
    // The group is whole before its timeout.
    let whole = encode_data_unsigned(&name("/unasked"), &[7; 1500]);
    for part in fragment_packet(&whole, 1000, 1) {
        rig.link.send(part).await.unwrap();
    }
    // The route is renewed; the reflexive one is taken back.
    let rib = rig.engine.rib();
    rib.add(&name("/r"), route(Some(rig.time.now() + secs(3))));
    rib.add(&name("/r"), route(Some(rig.time.now() + secs(3600))));
    let reflexive = rig.engine.reflexive();
    let now = rig.time.unix_nanos();
    assert!(reflexive.install(&name("/rfx/a"), APP, secs(4), now));
    reflexive.flush();
    let wakes = rig.time.wakes(sleep(secs(20))).await;
    assert!(wakes.len() <= 8, "woken after {wakes:?}");

    // A beacon whose source has none is asked for again an interval on.
    let a_lal = rig.service.a_lal_feature();
    a_lal.set_beacon(Some(Arc::new(|| None)), 1000);
    let wakes = rig.time.wakes(sleep(secs(20))).await;
    assert!(wakes.len() <= 25, "woken after {wakes:?}");
    rig.shutdown.shutdown().await;
}

fn route(expires_at: Option<Instant>) -> RibRoute {
    RibRoute {
        face_id: LINK,
        origin: 255,
        cost: 0,
        flags: 0,
        expires_at,
    }
}

/// A frame nobody acks is sent again at its RTO, though the link was idle for an hour before and
/// goes on being idle, and the sender does not wake in between.
#[tokio::test(start_paused = true)]
async fn a_lost_frame_is_sent_again_at_its_rto() {
    let rig = Rig::new().await;
    sleep(Duration::from_secs(3600)).await;
    let sent = rig.time.now();
    rig.ask("/far/a", Duration::from_secs(60)).await;
    let first = next(&rig.link, TICK).await.expect("sent at once");
    let mut again = None;
    let wakes = rig
        .time
        .wakes(async { again = next(&rig.link, RTO * 2).await })
        .await;
    assert_eq!(again.expect("not sent again"), first);
    on_time("the second copy", rig.time.now() - sent, RTO);
    assert!(wakes.len() <= 2, "woken while it waited: {wakes:?}");
    assert!(next(&rig.link, RTO * 4).await.is_none(), "one retry");
    assert_eq!(rig.service.reliability_feature().unacked_count(), 0);
    rig.shutdown.shutdown().await;
}

/// Each frame received is acked 5 ms later when nothing goes back meanwhile, the first after an
/// idle time and those after it.
#[tokio::test(start_paused = true)]
async fn an_ack_waits_five_milliseconds() {
    let rig = Rig::new().await;
    let peer = LpLinkService::with_reliability(ReliabilityConfig::ethernet());
    for round in 0..20u64 {
        sleep(Duration::from_millis(round * 7)).await;
        let wire = encode_data_unsigned(&name("/unasked").append(round.to_string()), b"x");
        let frame = peer.reliability_feature().frame(&wire, None).remove(0);
        let (seq, _) = extract_acks(&frame);
        let sent = rig.time.now();
        rig.link.send(frame).await.unwrap();
        let ack = next(&rig.link, Duration::from_secs(1))
            .await
            .expect("acked");
        on_time("the Ack", rig.time.now() - sent, Duration::from_millis(5));
        assert_eq!(extract_acks(&ack).1.as_slice(), [seq.unwrap()]);
    }
    rig.shutdown.shutdown().await;
}

/// Retransmissions are not put off by a sender that always has a packet to send.
#[tokio::test(start_paused = true)]
async fn a_busy_sender_still_sends_again() {
    let rig = Rig::new().await;
    let sent = rig.time.now();
    let mut names = 0u32;
    let (mut first, mut again) = (None, false);
    while !again && rig.time.now() - sent < RTO * 3 {
        for _ in 0..16 {
            rig.ask(&format!("/far/{names}"), Duration::from_secs(1))
                .await;
            names += 1;
        }
        sleep(Duration::from_millis(1)).await;
        while let Some(frame) = next(&rig.link, Duration::ZERO).await {
            again |= first.as_ref() == Some(&frame);
            first.get_or_insert(frame);
        }
    }
    assert!(again, "the first frame was not sent again");
    assert!(
        rig.time.now() - sent <= RTO + Duration::from_millis(55),
        "only after {:?}",
        rig.time.now() - sent
    );
    rig.shutdown.shutdown().await;
}

/// A beacon set on a face whose sender sleeps goes out, at its interval; one unset stops, and the
/// sender sleeps again.
#[tokio::test(start_paused = true)]
async fn a_beacon_set_while_the_sender_sleeps_goes_out_at_its_interval() {
    let rig = Rig::new().await;
    sleep(Duration::from_secs(10)).await;
    let every = Duration::from_millis(700);
    let beacon = Bytes::from_static(b"\x64\x04beep");
    let source = beacon.clone();
    let a_lal = rig.service.a_lal_feature();
    a_lal.set_beacon(
        Some(Arc::new(move || Some(source.clone()))),
        every.as_millis() as u64,
    );
    assert_eq!(next(&rig.link, TICK).await, Some(beacon.clone()));
    for _ in 0..5 {
        let last = rig.time.now();
        let came = next(&rig.link, every * 2).await;
        assert_eq!(came, Some(beacon.clone()));
        on_time("the beacon", rig.time.now() - last, every);
    }
    // What goes out puts it off.
    sleep(every / 2).await;
    rig.ask("/far/a", Duration::from_millis(100)).await;
    next(&rig.link, TICK).await.expect("sent");
    let last = rig.time.now();
    let mut came = Bytes::new();
    while came != beacon {
        came = next(&rig.link, every * 2).await.expect("a beacon");
    }
    let after = rig.time.now() - last;
    assert!(after >= every && after <= RTO + every + TICK, "{after:?}");

    a_lal.set_beacon(None, 0);
    // The nonces of the Interest are kept for a while.
    sleep(Duration::from_secs(60)).await;
    let minute = sleep(Duration::from_secs(60));
    assert_idle("unset", &rig.time.wakes(minute).await);
    assert!(next(&rig.link, TICK).await.is_none());
    rig.shutdown.shutdown().await;
}

/// The FIB says no deadline: a route is gone from it at its own, though a later one was slept
/// toward when it came, and one renewed stays.
#[tokio::test(start_paused = true)]
async fn a_route_ends_at_its_deadline() {
    let rig = Rig::new().await;
    let (rib, fib) = (rig.engine.rib(), rig.engine.fib());
    let secs = Duration::from_secs;
    let add = |uri: &str, after: Duration| {
        rib.add(&name(uri), route(Some(rig.time.now() + after)));
        rib.apply_to_fib(&name(uri), &fib);
    };
    let routed = |uri: &str| fib.lpm(&name(uri)).is_some();
    add("/later", secs(100));
    add("/renewed", secs(10));
    sleep(secs(1)).await;
    add("/soon", secs(9));
    add("/renewed", secs(30));
    sleep(secs(9) - TICK).await;
    assert!(routed("/soon"), "gone too early");
    sleep(TICK * 2).await;
    assert!(!routed("/soon"), "routed after its deadline");
    assert!(routed("/renewed") && routed("/later"));
    sleep(secs(21)).await;
    assert!(!routed("/renewed") && routed("/later"));
    rig.shutdown.shutdown().await;
}

/// The device slept, or its clock was set: the deadline of an Interest passed and the timer that
/// would have ended it stands. It is not answered, and the one asked now is not taken for a
/// repeat of it.
#[tokio::test(start_paused = true)]
async fn an_interest_that_expired_while_the_timers_stood_is_no_interest() {
    let rig = Rig::new().await;
    let link = async || {
        let frame = next(&rig.link, Duration::from_millis(100)).await?;
        Interest::decode(LpPacket::decode(frame).unwrap().fragment?).ok()
    };
    for asked_again in [true, false] {
        let uri = format!("/far/{asked_again}");
        rig.ask(&uri, Duration::from_secs(30)).await;
        link().await.expect("asked");
        rig.time.step_wall(Duration::from_secs(3600));
        if asked_again {
            rig.ask(&uri, Duration::from_secs(4)).await;
            link().await.expect("taken for a repeat");
        }
        let answer = encode_data_unsigned(&name(&uri), b"late");
        rig.link.send(answer).await.unwrap();
        let answered = next(&rig.app, Duration::from_millis(100)).await.is_some();
        assert_eq!(answered, asked_again);
    }
    let unsatisfied = rig.engine.face_states().get(&APP).map(|s| {
        let counted = &s.counters.in_unsatisfied_interests;
        counted.load(Ordering::Relaxed)
    });
    assert_eq!(unsatisfied, Some(2), "both expired, however found");
    rig.shutdown.shutdown().await;
}

/// A group whose rest never comes is dropped at its timeout with nothing else going on, and a
/// fragment that comes after it completes nothing.
#[tokio::test(start_paused = true)]
async fn a_partial_group_ends_at_its_timeout() {
    let rig = Rig::new().await;
    let mut parts = fragment_packet(&[7; 1500], 1000, 1);
    assert_eq!(parts.len(), 2);
    let timed_out = || rig.engine.reassembly_stats(LINK).map(|s| s.timed_out);
    sleep(Duration::from_secs(100)).await;
    rig.link.send(parts.remove(0)).await.unwrap();
    sleep(Duration::from_millis(4900)).await;
    assert_eq!(timed_out(), Some(0));
    sleep(Duration::from_millis(200)).await;
    assert_eq!(timed_out(), Some(1));
    rig.shutdown.shutdown().await;
}

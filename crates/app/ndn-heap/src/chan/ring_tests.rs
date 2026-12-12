//! Stage 4 in the heap (SHAPES-RING §4): the ring carrier, kind 5, the wrap, the offer and the
//! attach, over the in-memory host of [`super::ring_kit`] and nodes on one real forwarder. The
//! real ring (other uid, the host's budget, the whole path through shared memory) is
//! `ndn-ring-host`'s.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use ndn_packet::Data;

use super::answer::{ChanAnswer, session_data};
use super::ask::open_wrap;
use super::carrier::{CarrierHost, RingRefused};
use super::error::ChanError;
use super::key::ChannelKey;
use super::ring_kit::Host;
use super::route_tests::{Rig, emit, live, next, rig};
use super::rx::Delivery;
use super::rx_tests::eventually;
use super::setup_tests::{ask_of, judge_slot, record_of, signed_ask};
use super::verbs::{EmitOptions, GetNotice, LiveEnd, Window};
use super::wire::{
    Answer, CarrierOffer, ChanAsk, ChannelMode, RefusalCode, SessionRecord, carrier,
};
use crate::error::NextStep;
use crate::node::Node;
use crate::node::tests::space;
use crate::test_kit::n;
use crate::wire::ring_name;

/// The five octets of kind 5's parameters of an origin ring.
const ORIGIN: [u8; 11] = [1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];

fn on(host: &Arc<Host>) -> Arc<dyn CarrierHost> {
    Arc::new(Arc::clone(host))
}

/// Bob (the writer) and carol on one host of rings; alice, dave and the engine as `rig` makes
/// them. `relay`: the host also acts as the forwarder that reads every ring and carries it onward
/// (bob's link carrier), for the cases that have a receiver on no ring.
async fn ringed(relay: bool) -> (Rig, Arc<Host>) {
    let rig = rig(true).await;
    let host = Host::new();
    rig.bob().attach_ring_host(on(&host));
    rig.carol().attach_ring_host(on(&host));
    if relay {
        host.relay_to(
            rig.bob()
                .inner
                .chan
                .tx
                .carrier
                .get()
                .expect("bob attached a forwarder"),
            Arc::clone(&rig.bob().inner.chan.route),
        );
    }
    (rig, host)
}

/// `asker`'s ask of `sender`'s channel of `mode` listing `carriers`, answered by the sender
/// itself: the Data (raw and decoded) and its session.
async fn answer_to(
    asker: &Node,
    sender: &Node,
    mode: ChannelMode,
    carriers: Vec<u8>,
) -> (Bytes, Data, SessionRecord) {
    let ask = ChanAsk {
        carriers,
        ..ask_of(asker, mode)
    };
    let (_, interest) = signed_ask(asker, sender, &ask);
    let ChanAnswer::Session { wire, .. } = sender.inner.chan_answer(&interest, None).await else {
        panic!("a member's ask is answered");
    };
    let data = Data::decode(wire.clone()).unwrap();
    let Ok(Answer::Session(record)) = Answer::decode(data.content().unwrap().clone()) else {
        panic!("a session");
    };
    (wire, data, *record)
}

fn ring_of(host: &Host, bob: &Node, channel: u64) -> Arc<super::ring_kit::Ring> {
    host.ring(&ring_name(bob.name(), channel, &[0; 8]))
        .expect("bob offered the ring under its derived name")
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn a_ring_is_named_from_the_sender_the_id_and_the_tag_and_a_host_refusal_says_what_next() {
    let sender = n("/bob/phone");
    let name = ring_name(&sender, 0x0102_0304_0506_0708, &[0; 8]);
    let parts: Vec<(u64, Vec<u8>)> = name
        .components()
        .iter()
        .map(|c| (c.typ, c.value.to_vec()))
        .collect();
    assert_eq!(parts.len(), 5, "{name}");
    assert_eq!(parts[2], (32, b"chan".to_vec()), "32=chan");
    assert_eq!(parts[3], (32, b"ring".to_vec()), "32=ring");
    assert_eq!(parts[4].1, 0x0102_0304_0506_0708u64.to_be_bytes());
    assert_ne!(
        ring_name(&sender, 1, &[0; 8]),
        ring_name(&sender, 1, &[9; 8]),
        "a relay ring's tag is part of its name"
    );
    assert_eq!(RingRefused::NotHere.next(), NextStep::FixRequest);
    assert_eq!(RingRefused::Refused.next(), NextStep::RetryLater);
    assert_eq!(
        RingRefused::Declined("the ring has no free reader slots: try again".into()).next(),
        NextStep::RetryLater
    );
    assert_eq!(
        RingRefused::Declined("the owner runs as another user".into()).next(),
        NextStep::AskOwner
    );
    assert_eq!(
        RingRefused::Unavailable("the host's ring budget is spent".into()).next(),
        NextStep::FixLocal
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ask_that_lists_five_is_answered_with_a_ring_and_a_64_octet_wrap() {
    let (rig, host) = ringed(false).await;
    let (bob, carol, dave) = (rig.bob(), rig.carol(), rig.dave());
    assert_eq!(
        carol.inner.chan.rings.ask_carriers(true),
        [carrier::DATAGRAM, carrier::STREAM, carrier::RING],
        "a node with a host lists the ring carrier in its asks"
    );
    assert_eq!(
        dave.inner.chan.rings.ask_carriers(true),
        [carrier::DATAGRAM, carrier::STREAM],
        "and a node without one does not"
    );

    let (_, data, record) = answer_to(
        carol,
        bob,
        ChannelMode::Latest,
        vec![carrier::DATAGRAM, carrier::STREAM, carrier::RING],
    )
    .await;
    let five = record
        .carriers
        .iter()
        .find(|c| c.kind == carrier::RING)
        .expect("kind 5 is offered");
    assert_eq!(
        &five.params[..],
        &ORIGIN,
        "version 1, an origin ring, no delegated author, tag 0"
    );
    assert_eq!(
        record.wrap.len(),
        32 + 12 + 16 + 64,
        "the ephemeral key, the nonce, the tag and `K || ring secret`"
    );
    let (key, secret) = open_wrap(carol.recipient(), &record.wrap, &data.name).unwrap();
    assert_eq!(ChannelKey::from_bytes(key).id(), record.key_id);
    let ring = ring_of(&host, bob, record.id);
    assert_eq!(secret, Some(ring.secret), "the ring's secret is the wrap's");
    assert_eq!(
        ring.route, record.id,
        "the ring is bound for the channel's id"
    );

    // An ask that lists no ring gets the 32 octets and no kind 5, from the same channel's ring.
    let (_, data, plain) = answer_to(
        dave,
        bob,
        ChannelMode::Latest,
        vec![carrier::DATAGRAM, carrier::STREAM],
    )
    .await;
    assert_eq!(plain.id, record.id);
    assert!(plain.carriers.iter().all(|c| c.kind != carrier::RING));
    assert_eq!(plain.wrap.len(), 32 + 12 + 16 + 32);
    assert_eq!(
        open_wrap(dave.recipient(), &plain.wrap, &data.name)
            .unwrap()
            .1,
        None
    );
    assert_eq!(
        host.offers.load(Ordering::SeqCst),
        1,
        "the ring is offered once per channel, not once per ask"
    );

    // A channel in the `Ask` mode has no ring.
    let (_, _, query) = answer_to(
        carol,
        bob,
        ChannelMode::Ask,
        vec![carrier::DATAGRAM, carrier::STREAM, carrier::RING],
    )
    .await;
    assert!(query.carriers.iter().all(|c| c.kind != carrier::RING));
    assert_eq!(host.offers.load(Ordering::SeqCst), 1);
    // A mode of `emit` does: its own channel, its own ring.
    answer_to(
        carol,
        bob,
        ChannelMode::Reliable,
        vec![carrier::DATAGRAM, carrier::STREAM, carrier::RING],
    )
    .await;
    assert_eq!(host.offers.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_with_a_ring_and_a_32_octet_wrap_is_malformed_and_the_reverse() {
    let rig = rig(true).await;
    let (bob, carol) = (rig.bob(), rig.carol());
    let in_force = carol
        .inner
        .space_of(&space())
        .unwrap()
        .log
        .lock()
        .fold
        .in_force();
    let secret = [3u8; 32];
    let offer = |ring: bool| {
        let mut record = record_of(bob.name(), in_force.clone());
        record.carriers = vec![
            CarrierOffer {
                kind: carrier::DATAGRAM,
                params: Bytes::new(),
            },
            CarrierOffer {
                kind: carrier::STREAM,
                params: Bytes::new(),
            },
        ];
        if ring {
            record.carriers.push(CarrierOffer {
                kind: carrier::RING,
                params: Bytes::copy_from_slice(&ORIGIN),
            });
        }
        record
    };
    let judged = |record: SessionRecord, wrapped: Option<&[u8; 32]>| {
        let (_, interest) = signed_ask(carol, bob, &ask_of(carol, ChannelMode::Latest));
        let name = (*interest.name).clone();
        let wire = session_data(
            &*bob.inner.signer,
            &name,
            record,
            &ChannelKey::random(),
            &carol.recipient().public(),
            wrapped,
        )
        .unwrap();
        let data = Data::decode(wire).unwrap();
        async move { judge_slot(carol, bob, &name, data, None).await }
    };
    // Kind 5 offered, 32 octets wrapped: malformed.
    let refused = judged(offer(true), None)
        .await
        .expect_err("a ring with no secret");
    let ChanError::BadAnswer { why, .. } = &refused else {
        panic!("a bad answer, not {refused:?}");
    };
    assert!(
        why.contains("ring") && why.contains("32"),
        "it says why: {why}"
    );
    // No kind 5, 64 octets wrapped: malformed.
    let refused = judged(offer(false), Some(&secret))
        .await
        .expect_err("a secret with no ring");
    let ChanError::BadAnswer { why, .. } = &refused else {
        panic!("a bad answer, not {refused:?}");
    };
    assert!(
        why.contains("ring") && why.contains("64"),
        "it says why: {why}"
    );
    assert!(
        carol.inner.chan.sessions.all().is_empty(),
        "nothing was installed"
    );
    // The two that agree are sessions.
    judged(offer(false), None)
        .await
        .expect("no ring, 32 octets: a session");
    judged(offer(true), Some(&secret))
        .await
        .expect("a ring and 64 octets: a session");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_secret_is_in_the_wrap_and_nowhere_else_in_the_session() {
    let (rig, host) = ringed(false).await;
    let (bob, carol) = (rig.bob(), rig.carol());
    let (wire, data, record) = answer_to(
        carol,
        bob,
        ChannelMode::Window,
        vec![carrier::DATAGRAM, carrier::STREAM, carrier::RING],
    )
    .await;
    let ring = ring_of(&host, bob, record.id);
    assert!(
        !contains(&wire, &ring.secret),
        "the ring's secret is not in the clear anywhere in the session Data"
    );
    assert!(
        !contains(&wire, &[7u8; 32]),
        "nor is the relay slot's: the heap never sends it"
    );
    let (key, secret) = open_wrap(carol.recipient(), &record.wrap, &data.name).unwrap();
    assert_eq!(secret, Some(ring.secret), "it is in the wrap");
    assert_ne!(key, ring.secret);
    let five = record
        .carriers
        .iter()
        .find(|c| c.kind == carrier::RING)
        .unwrap();
    assert!(!contains(&five.params, &ring.secret));
    // And the wrap opens for nobody else.
    assert!(open_wrap(rig.dave().recipient(), &record.wrap, &data.name).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_receiver_on_the_same_host_reads_both_lanes_and_sends_one_unsub_and_no_keep() {
    let (rig, host) = ringed(false).await;
    let (bob, carol) = (rig.bob(), rig.carol());
    let mut items = live(carol);
    let info = carol.ask_channel(&space(), bob.name()).await.unwrap();
    eventually("HELLO came over the stream lane", || items.hello_seen()).await;
    let ring = ring_of(&host, bob, info.channel);
    assert_eq!(ring.attaches(), 1, "the receiver attached to the ring");
    assert_eq!(host.attach_calls.load(Ordering::SeqCst), 1);

    // The datagram lane: a small `Latest` message. The stream lane: one over a datagram frame.
    emit(bob, "/a", b"x").await;
    let got = next(&mut items).await.expect("a datagram");
    assert_eq!(
        (got.path.to_string(), &got.bytes[..]),
        ("/a".into(), &b"x"[..])
    );
    let big = vec![7u8; 20_000];
    bob.space(&space())
        .unwrap()
        .emit(&n("/big"), Bytes::from(big.clone()), EmitOptions::latest())
        .await
        .unwrap();
    let got = next(&mut items).await.expect("a message over a frame");
    assert_eq!(&got.bytes[..], &big[..]);
    let (datagrams, stream) = ring.published();
    assert!(datagrams >= 1, "{datagrams} datagrams");
    assert!(stream >= 2, "HELLO and the large message: {stream} frames");

    // One Unsub for the route, no Keep: the ring carries it.
    let route = &carol.inner.chan.route;
    eventually("the route is given up", || rig.sinks(info.channel) == 0).await;
    carol
        .inner
        .chan_route_tick(crate::rt::Instant::now() + Duration::from_secs(30));
    assert_eq!(route.unsubs.get(), 1, "one Unsub");
    assert_eq!(route.keeps.get(), 0, "no Keep");
    assert_eq!(rig.sinks(info.channel), 0, "and no route to copy from");

    // Were the forwarder to deliver a frame anyway, the replay window drops it: no duplicate.
    let frame = ring
        .log()
        .into_iter()
        .find(|(stream, _)| !stream)
        .expect("a datagram frame")
        .1;
    assert!(matches!(
        carol.deliver_frame(frame, 4242).await,
        Delivery::Dropped(_)
    ));
    assert!(
        tokio::time::timeout(Duration::from_millis(200), items.next())
            .await
            .is_err(),
        "nothing more is delivered"
    );
}

/// `Reliable` or `Window` over a ring: in order, none dropped, and a slow reader holds the writer.
async fn in_order_with_back_pressure(mode: ChannelMode, opts: EmitOptions) {
    let (rig, host) = ringed(false).await;
    let (bob, carol) = (rig.bob(), rig.carol());
    let mut items = live(carol);
    let info = carol
        .ask_channel_in(&space(), bob.name(), mode)
        .await
        .unwrap();
    eventually("HELLO", || items.hello_seen()).await;
    let ring = ring_of(&host, bob, info.channel);
    let heap = bob.space(&space()).unwrap();
    let total: u64 = 400;
    let emitting = async {
        for i in 0..total {
            let mut payload = vec![0u8; 8 * 1024];
            payload[..8].copy_from_slice(&i.to_be_bytes());
            heap.emit(&n("/m"), Bytes::from(payload), opts)
                .await
                .expect("bob is a writer");
        }
    };
    let reading = async {
        // Nothing is read for a while: 3 MiB does not fit the receiver's queue, so the receiver's
        // pipeline stops, the cursor stops, and the writer waits.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let (_, held) = ring.published();
        assert!(
            held < total,
            "the writer waits for the slow reader ({held} frames written of {total})"
        );
        for expected in 0..total {
            let got = next(&mut items)
                .await
                .unwrap_or_else(|notice| panic!("message {expected}: {notice:?}"));
            let seen = u64::from_be_bytes(got.bytes[..8].try_into().unwrap());
            assert_eq!(seen, expected, "in order, none dropped");
        }
    };
    tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(emitting, reading)
    })
    .await
    .expect("the writer resumes as the reader reads");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reliable_and_a_window_channel_over_a_ring_deliver_in_order_with_block_back_pressure() {
    in_order_with_back_pressure(ChannelMode::Reliable, EmitOptions::reliable()).await;
    in_order_with_back_pressure(ChannelMode::Window, EmitOptions::window(Window::DEFAULT)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_welcome_is_written_after_the_receiver_attached_and_a_late_attach_misses_nothing() {
    let (rig, host) = ringed(false).await;
    let (bob, carol) = (rig.bob(), rig.carol());
    // A value that stands is part of the welcome, with the HELLO.
    bob.space(&space())
        .unwrap()
        .emit(
            &n("/s"),
            Bytes::from_static(b"standing"),
            EmitOptions::latest().standing(Duration::from_secs(60)),
        )
        .await
        .unwrap();
    // The attach is slow, though not so slow that the gate gives up (1 s).
    *host.attach_delay.lock() = Duration::from_millis(400);
    let mut items = live(carol);
    let at = space();
    let ask = carol.ask_channel(&at, bob.name());
    let watching = async {
        // The answer makes the ring; the receiver's attach then takes 400 ms, so once the ring is
        // there nobody has attached yet and nothing is written.
        eventually("the answer made the ring", || host.all().len() == 1).await;
        let rings = host.all();
        assert_eq!(rings[0].attaches(), 0, "nobody attached yet");
        assert_eq!(
            rings[0].published().1,
            0,
            "the welcome waits for the receiver's attach: nothing is written before it"
        );
    };
    let (info, ()) = tokio::join!(ask, watching);
    let info = info.unwrap();
    eventually("HELLO", || items.hello_seen()).await;
    let got = next(&mut items).await.expect("the standing value");
    assert_eq!(
        (got.path.to_string(), &got.bytes[..]),
        ("/s".into(), &b"standing"[..])
    );
    let ring = ring_of(&host, bob, info.channel);
    assert_eq!(ring.attaches(), 1);
    assert_eq!(
        ring.unrouted.load(Ordering::SeqCst),
        0,
        "nothing was dropped"
    );
    assert!(ring.published().1 >= 2, "HELLO and the standing bracket");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_window_joiner_gets_its_replay_over_the_ring() {
    let (rig, host) = ringed(false).await;
    let (bob, carol) = (rig.bob(), rig.carol());
    let heap = bob.space(&space()).unwrap();
    for i in 0u8..5 {
        heap.emit(
            &n("/w"),
            Bytes::from(vec![i; 100]),
            EmitOptions::window(Window::DEFAULT),
        )
        .await
        .unwrap();
    }
    let mut items = live(carol);
    let info = carol
        .ask_channel_in(&space(), bob.name(), ChannelMode::Window)
        .await
        .unwrap();
    for i in 0u8..5 {
        let got = next(&mut items).await.expect("a replayed message");
        assert_eq!(&got.bytes[..], &[i; 100][..], "replayed in order");
    }
    assert_eq!(ring_of(&host, bob, info.channel).attaches(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fragmented_message_crosses_the_ring_whole_and_a_demoted_reader_loses_it_whole_and_is_told()
 {
    let (rig, host) = ringed(false).await;
    let (bob, carol) = (rig.bob(), rig.carol());
    let mut items = live(carol);
    let info = carol
        .ask_channel_in(&space(), bob.name(), ChannelMode::Reliable)
        .await
        .unwrap();
    eventually("HELLO", || items.hello_seen()).await;
    let ring = ring_of(&host, bob, info.channel);
    let heap = bob.space(&space()).unwrap();

    // Whole: 600 KiB is a run of fragments, each a stream frame of the ring.
    let big: Vec<u8> = (0..600 * 1024).map(|i| (i % 251) as u8).collect();
    heap.emit(
        &n("/big"),
        Bytes::from(big.clone()),
        EmitOptions::reliable(),
    )
    .await
    .unwrap();
    let got = next(&mut items).await.expect("the whole message");
    assert_eq!(got.bytes.len(), big.len());
    assert_eq!(&got.bytes[..], &big[..], "whole and unchanged");

    // Lost whole: the reader takes two fragments, stops, and is demoted while the writer waits.
    ring.set_slots(2);
    ring.allow_stream(0, Some(2));
    let lost = n("/lost");
    let sending = heap.emit(&lost, Bytes::from(big.clone()), EmitOptions::reliable());
    let demoting = async {
        tokio::time::sleep(Duration::from_millis(400)).await;
        ring.demote(0);
        tokio::time::sleep(Duration::from_millis(100)).await;
        ring.allow_stream(0, None);
    };
    let (sent, ()) = tokio::join!(sending, demoting);
    sent.expect("the writer went on without the demoted reader");
    heap.emit(
        &n("/after"),
        Bytes::from_static(b"after"),
        EmitOptions::reliable(),
    )
    .await
    .unwrap();
    let mut told = 0;
    loop {
        match next(&mut items).await {
            Ok(got) => {
                assert_ne!(got.bytes.len(), big.len(), "the message is not delivered");
                assert_eq!(&got.bytes[..], b"after");
                break;
            }
            Err(GetNotice::Lagged { missed }) => {
                assert!(missed > 0);
                told += 1;
            }
            Err(other) => panic!("{other:?}"),
        }
    }
    assert!(told >= 1, "the reader is told it lost something");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ask_listing_five_is_not_refused_nostream_and_a_failed_attach_is_told_nopath() {
    let (rig, host) = ringed(false).await;
    let (bob, carol, dave) = (rig.bob(), rig.carol(), rig.dave());
    // The first hop toward every receiver has no stream.
    rig.links[1].no_stream_hop.store(true, Ordering::SeqCst);

    // Without a ring to list, a `Reliable` ask is refused as it always was.
    let refused = dave
        .ask_channel_in(&space(), bob.name(), ChannelMode::Reliable)
        .await
        .expect_err("no stream reaches this receiver");
    let ChanError::Refused { code, .. } = &refused else {
        panic!("a signed refusal, not {refused:?}");
    };
    assert_eq!(*code, RefusalCode::NoStream);

    // Listing the ring: answered, the ring has a stream. The attach then fails, and it is told.
    let failing = Host::new();
    *failing.refuse_attach.lock() = Some(RingRefused::Declined(
        "the ring has no free reader slots: close a reader".into(),
    ));
    carol.attach_ring_host(on(&failing));
    let mut items = live(carol);
    let info = carol
        .ask_channel_in(&space(), bob.name(), ChannelMode::Reliable)
        .await
        .expect("an ask that lists five is not refused NoStream");
    let ring = ring_of(&host, bob, info.channel);
    assert_eq!(ring.attaches(), 0, "the failed attach joined nothing");
    let Err(GetNotice::LiveEnded(LiveEnd::NoPath { why: told })) =
        tokio::time::timeout(Duration::from_secs(10), items.next())
            .await
            .expect("told within 10 s")
            .expect("the stream is open")
    else {
        panic!("expected NoPath");
    };
    assert!(
        told.contains("no free reader slots"),
        "NoPath says the cause: {told}"
    );
    assert_eq!(failing.attach_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attach_from_another_host_is_not_here_and_costs_one_connect() {
    let (rig, host) = ringed(true).await;
    let (bob, carol) = (rig.bob(), rig.carol());
    // Carol is on another host: it knows no ring of bob's.
    let elsewhere = Host::new();
    carol.attach_ring_host(on(&elsewhere));
    let mut items = live(carol);
    let info = carol.ask_channel(&space(), bob.name()).await.unwrap();
    // Asked again (a renewal, an announce): the failed attempt is remembered for the session.
    carol.ask_channel(&space(), bob.name()).await.unwrap();
    carol.ask_channel(&space(), bob.name()).await.unwrap();
    assert_eq!(
        elsewhere.attach_calls.load(Ordering::SeqCst),
        1,
        "one failed connect per (sender, channel id)"
    );
    assert_eq!(ring_of(&host, bob, info.channel).attaches(), 0);
    // An ordinary receiver: route and Keeps, and the frames reach it through the forwarder.
    let route = &carol.inner.chan.route;
    eventually("a Keep was sent", || route.keeps.get() >= 1).await;
    assert_eq!(route.unsubs.get(), 0, "its route is the one it uses");
    eventually("the route is there", || rig.sinks(info.channel) == 1).await;
    let received = async {
        loop {
            emit(bob, "/a", b"x").await;
            if let Ok(Some(got)) =
                tokio::time::timeout(Duration::from_millis(300), items.next()).await
            {
                return got;
            }
        }
    };
    let got = tokio::time::timeout(Duration::from_secs(15), received)
        .await
        .expect("a frame through the forwarder");
    assert_eq!(&got.expect("an item").bytes[..], b"x");
    eventually("HELLO came through the forwarder", || items.hello_seen()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_that_cannot_run_rings_leaves_the_session_on_the_route() {
    // F4: `Unavailable` says nothing of where the sender is; the route works.
    let (rig, host) = ringed(true).await;
    let (bob, carol) = (rig.bob(), rig.carol());
    let cannot = Host::new();
    *cannot.refuse_attach.lock() =
        Some(RingRefused::Unavailable("no usable XDG_RUNTIME_DIR".into()));
    carol.attach_ring_host(on(&cannot));
    let mut items = live(carol);
    let info = carol.ask_channel(&space(), bob.name()).await.unwrap();
    let route = &carol.inner.chan.route;
    eventually("a Keep went out", || route.keeps.get() >= 1).await;
    assert_eq!(route.unsubs.get(), 0, "the working route is not given up");
    assert_eq!(ring_of(&host, bob, info.channel).attaches(), 0);
    let received = async {
        loop {
            emit(bob, "/a", b"x").await;
            match tokio::time::timeout(Duration::from_millis(300), items.next()).await {
                Ok(Some(Ok(got))) => return got,
                Ok(Some(Err(notice))) => panic!("told {notice:?}"),
                _ => {}
            }
        }
    };
    let got = tokio::time::timeout(Duration::from_secs(15), received)
        .await
        .expect("a frame through the forwarder");
    assert_eq!(&got.bytes[..], b"x");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_left_on_the_route_tries_the_ring_again_at_its_renewal() {
    // F4: a stalled owner does not downgrade the receiver for the session's life.
    let (rig, _host) = ringed(true).await;
    let (bob, carol) = (rig.bob(), rig.carol());
    let elsewhere = Host::new();
    carol.attach_ring_host(on(&elsewhere));
    let info = carol.ask_channel(&space(), bob.name()).await.unwrap();
    carol.ask_channel(&space(), bob.name()).await.unwrap();
    assert_eq!(elsewhere.attach_calls.load(Ordering::SeqCst), 1);
    // A renewal, once the left-on-the-route state is old enough: the ring is tried again.
    carol
        .inner
        .chan
        .rings
        .age_elsewhere(info.channel, super::rings::ELSEWHERE_FOR);
    carol.ask_channel(&space(), bob.name()).await.unwrap();
    assert_eq!(elsewhere.attach_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ring_offer_and_attach_redact_their_secrets_in_debug() {
    let host = Host::new();
    let name = n("/bob/phone/32=chan/32=ring/01");
    let offered = on(&host).offer_ring(&name, 1, 1_200).await.unwrap();
    let shown = format!("{offered:?}");
    assert!(shown.contains("redacted"), "{shown}");
    let ring = host.ring(&name).unwrap();
    let hex: String = ring.secret.iter().map(|b| format!("{b}, ")).collect();
    assert!(!shown.contains(&hex), "no secret octets: {shown}");
    assert!(!shown.contains("7, 7, 7"), "nor the relay's: {shown}");
    let attached = on(&host).attach_ring(&name, ring.secret).await.unwrap();
    assert!(!format!("{attached:?}").contains("reader: "));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_receiver_judged_in_arms_the_carriers_gate_once_per_welcome() {
    // F5: the heap calls `receiver_added` for each fresh receiver, so a gate that owes N attaches
    // can know N.
    let (rig, host) = ringed(false).await;
    let (bob, carol, dave) = (rig.bob(), rig.carol(), rig.dave());
    dave.attach_ring_host(on(&host));
    let _a = live(carol);
    let _b = live(dave);
    let at = space();
    let (first, second) = tokio::join!(
        carol.ask_channel(&at, bob.name()),
        dave.ask_channel(&at, bob.name())
    );
    let info = first.unwrap();
    second.unwrap();
    let ring = ring_of(&host, bob, info.channel);
    assert_eq!(ring.receivers_added(), 2, "one for each welcome queued");
    eventually("both attached", || ring.attaches() == 2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reader_behind_on_the_stream_lane_when_the_ring_ends_still_gets_what_it_holds() {
    // The datagram lane reads the ring's end at once; the stream lane still holds the tail of a
    // `Reliable` run. The node reads the second lane to its own end before it gives the ring up.
    let (rig, host) = ringed(false).await;
    let (bob, carol) = (rig.bob(), rig.carol());
    let mut items = live(carol);
    let info = carol
        .ask_channel_in(&space(), bob.name(), ChannelMode::Reliable)
        .await
        .unwrap();
    eventually("HELLO", || items.hello_seen()).await;
    let ring = ring_of(&host, bob, info.channel);
    ring.allow_stream(0, Some(0));
    let before = ring.published().1;
    let heap = bob.space(&space()).unwrap();
    for i in 0u8..5 {
        heap.emit(&n("/m"), Bytes::from(vec![i; 100]), EmitOptions::reliable())
            .await
            .unwrap();
    }
    eventually("the frames are in the ring", || ring.published().1 > before).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    ring.end(true);
    tokio::time::sleep(Duration::from_millis(300)).await;
    ring.allow_stream(0, None);
    for i in 0u8..5 {
        let got = next(&mut items).await.expect("a message the lane held");
        assert_eq!(&got.bytes[..], &[i; 100][..]);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_answer_to_a_ring_attached_session_gives_the_route_up_again() {
    let (rig, host) = ringed(false).await;
    let (bob, carol) = (rig.bob(), rig.carol());
    let items = live(carol);
    let info = carol.ask_channel(&space(), bob.name()).await.unwrap();
    eventually("HELLO", || items.hello_seen()).await;
    let route = &carol.inner.chan.route;
    eventually("the first Unsub", || route.unsubs.get() == 1).await;
    // The sender answers again (a renewal, an announce's ask): its session Data lays the route at
    // the forwarder again, so the receiver gives it up again, and still sends no Keep.
    carol.ask_channel(&space(), bob.name()).await.unwrap();
    assert_eq!(route.unsubs.get(), 2, "a second Unsub");
    assert_eq!(route.keeps.get(), 0, "and no Keep");
    eventually("no route to copy from", || rig.sinks(info.channel) == 0).await;
    assert_eq!(host.attach_calls.load(Ordering::SeqCst), 1, "attached once");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ring_that_ends_makes_the_receiver_ask_again_and_use_the_route() {
    let (rig, host) = ringed(true).await;
    let (bob, carol) = (rig.bob(), rig.carol());
    let mut items = live(carol);
    let info = carol.ask_channel(&space(), bob.name()).await.unwrap();
    eventually("HELLO over the ring", || items.hello_seen()).await;
    let ring = ring_of(&host, bob, info.channel);
    assert_eq!(ring.attaches(), 1);
    let route = &carol.inner.chan.route;
    assert_eq!(route.keeps.get(), 0);

    // The ring's writer left: the node asks the sender again at once. The sender's channel is the
    // same one (its node did not end), so the answer offers the same ring, which is gone: the
    // receiver is not sent to it again (it would find none), and is an ordinary one now, with
    // its route and Keeps.
    let answered = bob.inner.chan.stats.answered.get();
    ring.end(false);
    eventually("the node asked the sender again", || {
        bob.inner.chan.stats.answered.get() > answered
    })
    .await;
    eventually("a Keep went out", || route.keeps.get() >= 1).await;
    eventually("the route is back", || rig.sinks(info.channel) >= 1).await;
    assert_eq!(
        host.attach_calls.load(Ordering::SeqCst),
        1,
        "the ended ring is not tried again for this session"
    );
    assert_eq!(
        route.unsubs.get(),
        1,
        "the one Unsub of the attach, and no other"
    );
    let received = async {
        loop {
            emit(bob, "/z", b"z").await;
            if let Ok(Some(Ok(got))) =
                tokio::time::timeout(Duration::from_millis(300), items.next()).await
            {
                return got;
            }
        }
    };
    let got = tokio::time::timeout(Duration::from_secs(15), received)
        .await
        .expect("a frame through the forwarder");
    assert_eq!(&got.bytes[..], b"z");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ring_that_ends_after_the_senders_channel_did_is_followed_to_the_new_channels_ring() {
    let (rig, host) = ringed(false).await;
    let (bob, carol) = (rig.bob(), rig.carol());
    let items = live(carol);
    let info = carol.ask_channel(&space(), bob.name()).await.unwrap();
    eventually("HELLO over the ring", || items.hello_seen()).await;
    let old = ring_of(&host, bob, info.channel);

    // The sender ends its channel (its `END` goes over the ring) and its ring ends with it.
    assert!(bob.inner.chan_close(&space(), ChannelMode::Latest, 0));
    // The `END` comes before the writer's end of stream, as it does from a real writer.
    eventually("the END reached carol", || {
        carol
            .inner
            .chan
            .sessions
            .get(info.channel)
            .is_none_or(|session| session.ended().is_some())
    })
    .await;
    old.end(true);
    eventually(
        "the node asked again and attached to the new channel's ring",
        || host.offers.load(Ordering::SeqCst) == 2 && host.attach_calls.load(Ordering::SeqCst) == 2,
    )
    .await;
    let new = host
        .all()
        .into_iter()
        .find(|ring| ring.route != info.channel)
        .expect("the sender's new channel has a ring of its own");
    eventually("attached to it", || new.attaches() == 1).await;
    // Its frames reach a reader that asks for them.
    let mut again = live(carol);
    let received = async {
        loop {
            emit(bob, "/n", b"n").await;
            if let Ok(Some(Ok(got))) =
                tokio::time::timeout(Duration::from_millis(300), again.next()).await
            {
                return got;
            }
        }
    };
    let got = tokio::time::timeout(Duration::from_secs(15), received)
        .await
        .expect("a frame over the new ring");
    assert_eq!(&got.bytes[..], b"n");
    assert!(new.published().0 >= 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn batch_done_is_called_after_each_pass_and_a_publish_outside_a_pass_notifies_at_once() {
    let (rig, host) = ringed(false).await;
    let (bob, carol) = (rig.bob(), rig.carol());
    let mut items = live(carol);
    let info = carol.ask_channel(&space(), bob.name()).await.unwrap();
    eventually("HELLO", || items.hello_seen()).await;
    let ring = ring_of(&host, bob, info.channel);
    let heap = bob.space(&space()).unwrap();
    let (before_wakes, before_published) = (ring.wakes(), ring.published().0);
    // A burst of messages that each fill a frame: the first leaves alone, the rest in a pass of
    // the carrier's writer task.
    let total = 20;
    for i in 0..total {
        heap.emit(
            &n(&format!("/p{i}")),
            Bytes::from(vec![i as u8; 5_000]),
            EmitOptions::latest(),
        )
        .await
        .unwrap();
    }
    for _ in 0..total {
        next(&mut items).await.expect("every message arrives");
    }
    let published = ring.published().0 - before_published;
    let wakes = ring.wakes() - before_wakes;
    assert_eq!(published, total, "a frame each");
    assert_eq!(
        ring.batch_begins(),
        ring.batch_dones(),
        "every pass that began is done"
    );
    assert!(ring.batch_dones() >= 1);
    assert_eq!(
        ring.outside_pass(),
        0,
        "the heap hands the carrier no datagram outside a pass"
    );
    assert!(
        wakes <= ring.batch_dones(),
        "the readers are woken once for each pass at most"
    );
    // How many frames a pass holds depends on how the writer task is scheduled: never more wakes
    // than frames, and one wake per pass whatever it held.
    assert!(wakes <= published, "{wakes} wakes for {published} frames");

    // What the ring carrier owes in return: a publish made outside a pass wakes at once.
    let name = n("/bob/phone/32=chan/32=ring/00");
    let offered = on(&host).offer_ring(&name, 1, 1_200).await.expect("a ring");
    let alone = host.ring(&name).unwrap();
    offered
        .carrier
        .try_send_datagram(Bytes::from_static(b"alone"))
        .unwrap();
    assert_eq!(alone.wakes(), 1, "no pass, no wait: it wakes at once");
    offered.carrier.batch_begin();
    offered
        .carrier
        .try_send_datagram(Bytes::from_static(b"inside"))
        .unwrap();
    assert_eq!(alone.wakes(), 1, "inside a pass it does not");
    offered.carrier.batch_done();
    assert_eq!(alone.wakes(), 2, "the pass wakes once, when it is done");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_that_cannot_run_a_ring_leaves_the_channel_on_the_fixed_route_and_offers_no_five() {
    let (rig, host) = ringed(false).await;
    let (bob, carol) = (rig.bob(), rig.carol());
    *host.refuse_offer.lock() = Some(RingRefused::Unavailable(
        "the host's ring budget is spent: close channels or raise the budget".into(),
    ));
    let (_, data, record) = answer_to(
        carol,
        bob,
        ChannelMode::Latest,
        vec![carrier::DATAGRAM, carrier::STREAM, carrier::RING],
    )
    .await;
    assert!(
        record.carriers.iter().all(|c| c.kind != carrier::RING),
        "no ring, no kind 5"
    );
    assert_eq!(record.wrap.len(), 32 + 12 + 16 + 32, "the 32-octet wrap");
    assert_eq!(
        open_wrap(carol.recipient(), &record.wrap, &data.name)
            .unwrap()
            .1,
        None
    );
    assert!(host.all().is_empty());
}

/// A host that implements what a ring host must and nothing of R9: the defaults answer.
struct Bare;

impl CarrierHost for Bare {
    fn offer_ring(
        &self,
        _: &ndn_foundation_types::Name,
        _: u64,
        _: usize,
    ) -> super::carrier::CarrierFuture<'_, Result<super::carrier::RingOffered, RingRefused>> {
        Box::pin(async { Err(RingRefused::NotHere) })
    }

    fn attach_ring(
        &self,
        _: &ndn_foundation_types::Name,
        _: [u8; 32],
    ) -> super::carrier::CarrierFuture<'_, Result<super::carrier::RingAttached, RingRefused>> {
        Box::pin(async { Err(RingRefused::NotHere) })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_that_implements_no_delegated_ring_says_what_to_implement() {
    let refused = Bare
        .offer_delegated(&n("/app/ring"), 1_200)
        .await
        .expect_err("the default makes no ring");
    let RingRefused::Unavailable(words) = &refused else {
        panic!("not Unavailable: {refused:?}");
    };
    assert!(words.contains("offer_delegated"), "{words}");
    assert!(words.contains("relay slot free"), "{words}");
    assert_eq!(
        refused.next(),
        NextStep::FixLocal,
        "the host is the app's to fix"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delegated_ring_has_two_secrets_no_engine_and_ends_when_its_carrier_is_dropped() {
    let host = Host::new();
    let name = n("/app/ring/1");
    let offered = on(&host)
        .offer_delegated(&name, 1_200)
        .await
        .expect("a ring");
    assert_ne!(offered.secret, offered.relay_secret, "two secrets");
    assert_ne!(offered.secret, [0; 32]);
    assert_eq!(
        host.ring(&name).unwrap().relay_bound.lock().clone(),
        None,
        "the relay slot is free: the app binds no engine"
    );
    // The holder's host binds the relay slot with both of the app's secrets; the audience secret
    // is not the relay secret, and the slot is bound once.
    assert!(matches!(
        on(&host)
            .attach_relay(&name, offered.secret, offered.secret, 7)
            .await
            .unwrap_err(),
        RingRefused::Refused
    ));
    let bound = on(&host)
        .attach_relay(&name, offered.secret, offered.relay_secret, 7)
        .await
        .expect("the relay secret binds");
    assert!(matches!(
        on(&host)
            .attach_relay(&name, offered.secret, offered.relay_secret, 8)
            .await
            .unwrap_err(),
        RingRefused::Declined(_)
    ));
    // A reader attaches with the audience secret, and not with the relay's.
    assert!(matches!(
        on(&host)
            .attach_ring(&name, offered.relay_secret)
            .await
            .unwrap_err(),
        RingRefused::Refused
    ));
    let attached = on(&host)
        .attach_ring(&name, offered.secret)
        .await
        .expect("the audience secret attaches");
    // Both classes go through the one carrier.
    assert!(offered.carrier.has_stream());
    offered
        .carrier
        .try_send_datagram(Bytes::from_static(b"d"))
        .unwrap();
    offered
        .carrier
        .send_stream(Bytes::from_static(b"s"))
        .await
        .unwrap();
    assert_eq!(
        attached.reader.recv_datagram().await,
        super::carrier::RingItem::Frame(Bytes::from_static(b"d"))
    );
    assert_eq!(
        attached.reader.recv_stream().await,
        super::carrier::RingItem::Frame(Bytes::from_static(b"s"))
    );
    // The last handle dropped: both lanes end and the ring is forgotten.
    drop(bound);
    drop(offered);
    let end = Duration::from_secs(2);
    assert_eq!(
        tokio::time::timeout(end, attached.reader.recv_datagram())
            .await
            .expect("the datagram lane ends"),
        super::carrier::RingItem::End { clean: true }
    );
    assert_eq!(
        tokio::time::timeout(end, attached.reader.recv_stream())
            .await
            .expect("the stream lane ends"),
        super::carrier::RingItem::End { clean: true }
    );
    assert!(host.ring(&name).is_none());
    assert_eq!(host.delegated_closed.load(Ordering::SeqCst), 1);
}

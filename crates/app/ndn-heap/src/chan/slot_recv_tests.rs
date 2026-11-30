//! Author slots on the receiver (docs/specs/channel.md §3.8, SHAPES-RING §4.5): a receiver asks
//! the slots of a sender it lacks and holds one session for each, one `Items` takes every slot of
//! (sender, mode) with no order between slots, `Latest` coalesces per (slot, path), a slot that
//! ends is told `AuthorEnded` while the others go on and `LiveEnded` waits for the last, a
//! retraction names its slot, and a session of another slot than the one asked is refused.

use std::time::Duration;

use bytes::Bytes;
use futures::FutureExt;
use ndn_foundation_types::Name;
use ndn_packet::Interest;
use ndn_packet::encode::InterestBuilder;
use ndn_transport::FaceId;

use super::carrier_kit::LinkConfig;
use super::checkpoint_flow_tests::{Bars, Ck, HOLDER, HONEST};
use super::config::ChannelConfig;
use super::error::ChanError;
use super::items::Items;
use super::rx_tests::{Wire, eventually, rig_with, shared, wire};
use super::sessions::EndReason;
use super::setup_tests::{
    ask_of, crafted, judge_slot, public_with, record_of, rig, shared as shared_space, signed_ask,
};
use super::verbs::{
    EmitOptions, GetNotice, GetOptions, Got, Kind, Live, LiveEnd, Select, StateNotices,
};
use super::wire::Announce;
use super::wire::ChannelMode::Latest;
use crate::log::Alert;
use crate::node::tests::{space, world};
use crate::test_kit::n;
use crate::wire::{chan_prefix, sync_group_of};

const X: Bytes = Bytes::from_static(b"x");

fn emitted_only() -> GetOptions {
    GetOptions {
        kept: false,
        ..GetOptions::default()
    }
}

fn items_of(w: &Wire) -> Items {
    w.carol()
        .space(&space())
        .unwrap()
        .get(Select::Prefix(Name::root()), emitted_only())
        .unwrap()
}

/// Hand Carol what the link holds, and read what her `Items` queued, until `done` holds of
/// everything read so far.
async fn pump_until(
    w: &Wire,
    items: &mut Items,
    mut done: impl FnMut(&[Result<Got, GetNotice>]) -> bool,
) -> Vec<Result<Got, GetNotice>> {
    let started = std::time::Instant::now();
    let mut all = Vec::new();
    loop {
        w.pump(|_| {}).await;
        while let Some(Some(next)) = items.next().now_or_never() {
            all.push(next);
        }
        if done(&all) {
            return all;
        }
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "not within 20 s: read so far {all:?}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn slot_of(got: &Got) -> u16 {
    let Kind::Emitted(e) = &got.kind else {
        panic!("an emission: {got:?}")
    };
    e.slot
}

fn items_only(read: &[Result<Got, GetNotice>]) -> Vec<(u16, Vec<u8>)> {
    read.iter()
        .filter_map(|r| r.as_ref().ok())
        .map(|g| (slot_of(g), g.bytes.to_vec()))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_receiver_asks_each_missing_slot_once_and_holds_all() {
    let rig = rig(&["/alice/laptop", "/bob/phone"]).await;
    let (share, change) = public_with(&["/bob"], &[]);
    let heap = shared_space(&rig, share, change).await;
    let (alice, bob) = (&rig.nodes[0], &rig.nodes[1]);
    // Eight live slots: the most a sender has, slot 0 (the node's own, made by its first
    // emission) and seven of apps.
    heap.emit(&n("/p"), X, EmitOptions::latest()).await.unwrap();
    let apps: Vec<u16> = (0..7)
        .map(|_| heap.held().open_slot(Latest).unwrap())
        .collect();
    assert_eq!(apps, (1..=7).collect::<Vec<u16>>());
    let slots: Vec<u16> = (0..=7).collect();

    let info = bob
        .ask_channel_in(&space(), alice.name(), Latest)
        .await
        .expect("a blind ask is answered with the lowest live slot");
    assert_eq!((info.slot, info.slots.clone()), (0, slots.clone()));
    eventually("bob holds a session for each of the eight slots", || {
        bob.inner.chan.sessions.all().len() == 8
    })
    .await;

    let mut held: Vec<u16> = bob
        .inner
        .chan
        .sessions
        .all()
        .iter()
        .map(|s| s.slot())
        .collect();
    held.sort();
    assert_eq!(held, slots, "one session for each slot");
    let ids: std::collections::HashSet<u64> = bob
        .inner
        .chan
        .sessions
        .all()
        .iter()
        .map(|s| s.id())
        .collect();
    assert_eq!(ids.len(), 8, "each slot is a channel of its own");
    // One ask for each slot: the blind one answered slot 0, seven for the others. All eight fit
    // the sender's per-asker burst, so none was refused as congestion.
    assert_eq!(bob.inner.chan.stats.asked.get(), 8, "once each");
    assert_eq!(
        alice.inner.chan.stats.throttled.get(),
        0,
        "the eighth ask is within the burst"
    );
    assert_eq!(alice.inner.chan.stats.refused.get(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_for_another_slot_than_asked_is_bad_answer() {
    let rig = rig(&["/alice/laptop", "/bob/phone"]).await;
    let (share, change) = public_with(&["/bob"], &[]);
    shared_space(&rig, share, change).await;
    let (alice, bob) = (&rig.nodes[0], &rig.nodes[1]);
    let ask_for = |slot: Option<u16>| {
        let mut ask = ask_of(bob, Latest);
        ask.slot = slot;
        let (_, interest) = signed_ask(bob, alice, &ask);
        (*interest.name).clone()
    };
    let slot_one = || {
        let mut record = record_of(alice.name(), None);
        record.slot = 1;
        record.slots = vec![1];
        record
    };

    // Asked for slot 2, answered slot 1: nothing is installed.
    let name = ask_for(Some(2));
    let data = crafted(alice, bob, &name, slot_one());
    match judge_slot(bob, alice, &name, data, Some(2)).await {
        Err(ChanError::BadAnswer { why, .. }) => assert!(
            why.contains("author slot 1") && why.contains('2') && !why.contains("predates"),
            "it names both slots: {why}"
        ),
        other => panic!("a session for another slot is a bad answer: {other:?}"),
    }
    assert!(
        bob.inner.chan.sessions.all().is_empty(),
        "nothing installed"
    );

    // Asked for no slot, any slot is taken; asked for the slot answered, it is taken.
    let name = ask_for(None);
    let data = crafted(alice, bob, &name, slot_one());
    let session = judge_slot(bob, alice, &name, data, None)
        .await
        .expect("an ask that names no slot takes the slot answered");
    assert_eq!(session.slot(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_older_sender_answers_slot_zero_and_a_receiver_that_asked_for_two_refuses_it_naming_the_cause()
 {
    let rig = rig(&["/alice/laptop", "/bob/phone"]).await;
    let (share, change) = public_with(&["/bob"], &[]);
    shared_space(&rig, share, change).await;
    let (alice, bob) = (&rig.nodes[0], &rig.nodes[1]);
    let mut ask = ask_of(bob, Latest);
    ask.slot = Some(2);
    let (_, interest) = signed_ask(bob, alice, &ask);
    let name = (*interest.name).clone();
    // A sender that predates slots skips the ask's slot and answers a session with none: slot 0.
    let older = record_of(alice.name(), None);
    assert_eq!((older.slot, older.slots.clone()), (0, vec![0]));
    let data = crafted(alice, bob, &name, older.clone());
    match judge_slot(bob, alice, &name, data, Some(2)).await {
        Err(e @ ChanError::BadAnswer { .. }) => {
            let ChanError::BadAnswer { why, .. } = &e else {
                unreachable!()
            };
            assert!(
                why.contains("predates author slots") && why.contains("ask without a slot"),
                "it names the cause and what to do: {why}"
            );
        }
        other => panic!("slot 0 for a slot asked above 0 is refused: {other:?}"),
    }
    assert!(
        bob.inner.chan.sessions.all().is_empty(),
        "nothing installed"
    );

    // Control: asked for slot 0 (or none), the same sender is taken.
    let mut ask = ask_of(bob, Latest);
    ask.slot = Some(0);
    let (_, interest) = signed_ask(bob, alice, &ask);
    let name = (*interest.name).clone();
    let data = crafted(alice, bob, &name, older);
    judge_slot(bob, alice, &name, data, Some(0))
        .await
        .expect("slot 0 for slot 0 is what an older sender answers");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_slot_ending_is_told_author_ended_and_the_others_go_on_and_live_ended_waits_for_the_last()
 {
    let w = wire(LinkConfig::default()).await;
    w.rig.nodes[1]
        .inner
        .chan
        .tick_paused
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let bob = w.bob();
    let bob_name = w.rig.nodes[1].name().clone();
    let (one, two) = (
        bob.held().open_slot(Latest).unwrap(),
        bob.held().open_slot(Latest).unwrap(),
    );
    let mut items = items_of(&w);
    let info = w.join(Latest).await;
    assert_eq!(info.slots, vec![one, two]);
    eventually("carol holds both slots", || {
        w.carol().inner.chan.sessions.all().len() == 2
    })
    .await;
    // Both have delivered, so the receiver has a channel for each.
    for slot in [one, two] {
        bob.held()
            .emit_slot(slot, &n("/p"), X, EmitOptions::latest())
            .await
            .unwrap();
    }
    pump_until(&w, &mut items, |read| items_only(read).len() == 2).await;

    // Slot one ends: told once, as the end of an author, and nothing says the stream is over.
    assert!(bob.held().close_slot(Latest, one));
    let read = pump_until(&w, &mut items, |read| {
        read.iter()
            .any(|r| matches!(r, Err(GetNotice::AuthorEnded { .. })))
    })
    .await;
    assert_eq!(
        read.iter()
            .filter_map(|r| r.as_ref().err())
            .collect::<Vec<_>>(),
        vec![&GetNotice::AuthorEnded {
            writer: bob_name.clone(),
            slot: one,
            reason: EndReason::Closed,
        }],
        "one slot ended while the other is held: AuthorEnded, no LiveEnded"
    );
    // The other slot goes on.
    bob.held()
        .emit_slot(
            two,
            &n("/p"),
            Bytes::from_static(b"y"),
            EmitOptions::latest(),
        )
        .await
        .unwrap();
    let read = pump_until(&w, &mut items, |read| !items_only(read).is_empty()).await;
    assert_eq!(items_only(&read), vec![(two, b"y".to_vec())]);
    assert!(
        read.iter().all(|r| r.is_ok()),
        "nothing was told of slot two: {read:?}"
    );

    // The last slot ends: now the stream's live part is over.
    assert!(bob.held().close_slot(Latest, two));
    let read = pump_until(&w, &mut items, |read| read.iter().any(|r| r.is_err())).await;
    assert_eq!(
        read.iter()
            .filter_map(|r| r.as_ref().err())
            .collect::<Vec<_>>(),
        vec![&GetNotice::LiveEnded(LiveEnd::Ended {
            writer: bob_name,
            reason: EndReason::Closed,
        })],
        "the last slot is told as the only channel of a sender always was"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn latest_coalesces_per_slot_and_path_so_two_apps_writing_one_path_both_deliver() {
    let w = wire(LinkConfig::default()).await;
    w.rig.nodes[1]
        .inner
        .chan
        .tick_paused
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let bob = w.bob();
    let (one, two) = (
        bob.held().open_slot(Latest).unwrap(),
        bob.held().open_slot(Latest).unwrap(),
    );
    let mut items = items_of(&w);
    w.join(Latest).await;
    eventually("carol holds both slots", || {
        w.carol().inner.chan.sessions.all().len() == 2
    })
    .await;
    // Two apps write one path; the first writes it twice before anything is read.
    for (slot, bytes) in [(one, "a1"), (two, "b"), (one, "a2")] {
        bob.held()
            .emit_slot(slot, &n("/p"), Bytes::from(bytes), EmitOptions::latest())
            .await
            .unwrap();
    }
    let read = pump_until(&w, &mut items, |read| {
        items_only(read).iter().any(|(s, b)| *s == two && b == b"b")
            && items_only(read)
                .iter()
                .any(|(s, b)| *s == one && b == b"a2")
    })
    .await;
    let mut seen: Vec<(u16, Vec<u8>)> = items_only(&read);
    // Drain what the coalescing queue still holds.
    w.pump(|_| {}).await;
    while let Some(Some(next)) = items.next().now_or_never() {
        let got = next.expect("items only");
        seen.push((slot_of(&got), got.bytes.to_vec()));
    }
    // Per (slot, path) the newest wins, and the two slots never take each other's place: the
    // reader tells them apart by the slot.
    let newest = |slot: u16| seen.iter().rev().find(|(s, _)| *s == slot).cloned();
    assert_eq!(newest(one), Some((one, b"a2".to_vec())));
    assert_eq!(newest(two), Some((two, b"b".to_vec())));
    assert!(
        seen.iter().filter(|(s, _)| *s == two).count() == 1,
        "slot two wrote the path once and was not coalesced into slot one's: {seen:?}"
    );
}

/// A key holder's forgery in slot 2's channel, exposed by slot 2's checkpoint: the retraction and
/// the alert name slot 2, and the sequences are its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retracted_names_the_slot_and_only_its_sequences() {
    let rig = rig_with(
        world(&["/alice/laptop", "/bob/phone", "/carol/tablet"]).await,
        ChannelConfig::default(),
    )
    .await;
    shared(&rig).await;
    for node in &rig.nodes {
        node.inner
            .chan
            .checkpoints_off
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }
    let link = super::carrier_kit::Link::new(LinkConfig {
        datagram_capacity: 100_000,
        ..LinkConfig::default()
    });
    rig.nodes[1].attach_carrier(link.clone());
    let bars = std::sync::Arc::new(Bars::default());
    rig.nodes[2].attach_bar(bars.clone());
    let heap = rig.nodes[2].space(&space()).expect("carol is a member");
    let alerts_feed = heap
        .get(
            Select::Prefix(Name::root()),
            GetOptions {
                kept: false,
                live: Live::Off,
                state: StateNotices::ALERTS,
                ..GetOptions::default()
            },
        )
        .expect("carol may read");
    let items = heap
        .get(Select::Prefix(Name::root()), emitted_only())
        .expect("carol may read");
    // Bob's two apps have a channel each; Carol holds both and the forgery is in slot 2's.
    let bob_heap = rig.nodes[1].space(&space()).unwrap();
    let (one, two) = (
        bob_heap.held().open_slot(Latest).unwrap(),
        bob_heap.held().open_slot(Latest).unwrap(),
    );
    let bob_name = rig.nodes[1].name().clone();
    rig.nodes[2]
        .ask_channel_slot_in(&space(), &bob_name, Latest, one)
        .await
        .expect("slot one");
    let info = rig.nodes[2]
        .ask_channel_slot_in(&space(), &bob_name, Latest, two)
        .await
        .expect("slot two");
    assert_eq!((info.slot, info.slots.clone()), (two, vec![one, two]));
    let send = rig.nodes[1]
        .inner
        .chan
        .channels
        .current(&space(), Latest, two)
        .expect("slot two's channel");
    let session = rig.nodes[2].inner.chan.sessions.get(info.channel).unwrap();
    let cipher = super::aead::FrameCipher::new(&send.frame_key, session.terms().aead);
    link.take_stream();
    let mut ck = Ck {
        rig,
        link,
        info,
        send,
        cipher,
        bars,
        items,
        alerts_feed,
        mode: Latest,
        t0: crate::rt::Instant::now(),
    };
    ck.pause_tick();
    let s = ck.start();
    let g0 = ck.data(s, 0, b"one");
    let g1 = ck.data(s + 1, 1, b"two");
    let forged = ck.data(s + 2, 2, b"forged");
    ck.data_in(&g0, HONEST, 1).await;
    ck.data_in(&g1, HONEST, 2).await;
    ck.data_in(&forged, HOLDER, 3).await;
    // All three are delivered as the sender's inside the window, each told with slot two.
    assert_eq!(ck.got().len(), 3);
    let cp = ck.checkpoint(s + 3, s, s + 3, &[&g0, &g1]);
    ck.checkpoint_in(&cp, HONEST, 22).await;

    assert_eq!(
        ck.alerts(),
        vec![Alert::ChannelForgery {
            writer: bob_name.clone(),
            channel: ck.info.channel,
            slot: two,
            key_epoch: ck.send.key_epoch,
            seq: s + 2,
            via: FaceId(HOLDER),
        }]
    );
    let mut told = Vec::new();
    while let Some(notice) = ck.notice() {
        told.push(notice);
    }
    assert_eq!(
        told,
        vec![GetNotice::Retracted {
            writer: bob_name,
            slot: two,
            from: s + 2,
            to: s + 2,
        }],
        "slot two's sequences, and only those"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_announce_lists_the_slots_and_a_hearer_asks_the_ones_it_lacks() {
    let rig = rig(&["/alice/laptop", "/bob/phone"]).await;
    let (share, change) = public_with(&["/bob"], &[]);
    let heap = shared_space(&rig, share, change).await;
    let (alice, bob) = (&rig.nodes[0], &rig.nodes[1]);
    let slots: Vec<u16> = (0..3)
        .map(|_| heap.held().open_slot(Latest).unwrap())
        .collect();
    assert_eq!(slots, vec![1, 2, 3]);
    let _listening = bob.inner.chan_listen(&space());
    alice.inner.chan_announce(&space()).await;

    eventually(
        "bob holds a session for each slot the announce lists",
        || {
            slots.iter().all(|slot| {
                bob.inner
                    .chan
                    .sessions
                    .find_slot(&space(), alice.name(), Latest, *slot)
                    .is_some()
            })
        },
    )
    .await;
    let s = &bob.inner.chan.stats;
    assert_eq!(
        s.asked.get(),
        3,
        "one ask for each slot the announce lists, none for slot 0 that is not live"
    );
    assert!(
        bob.inner
            .chan
            .sessions
            .find_slot(&space(), alice.name(), Latest, 0)
            .is_none()
    );
    // What is held is not asked again by the next announce.
    alice.inner.chan_announce(&space()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(s.asked.get(), 3, "a usable session makes no ask");
}

/// The answer of `sender` to `asker`'s ask for `slot`, crafted as a hostile sender makes it: the
/// session is for `slot` and lists `listed` as its live slots. Taken as the asker's own ask
/// would take it.
async fn take(
    sender: &crate::node::Node,
    asker: &crate::node::Node,
    slot: u16,
    listed: &[u16],
) -> Result<std::sync::Arc<super::sessions::RecvSession>, ChanError> {
    let mut ask = ask_of(asker, Latest);
    ask.slot = Some(slot);
    let (_, interest) = signed_ask(asker, sender, &ask);
    let name = (*interest.name).clone();
    let mut record = record_of(sender.name(), None);
    record.id = 1000 + u64::from(slot);
    record.slot = slot;
    record.slots = listed.to_vec();
    let data = crafted(sender, asker, &name, record);
    judge_slot(asker, sender, &name, data, Some(slot)).await
}

/// channel.md §6: a receiver holds at most 8 sessions for a (space, sender, mode), one per slot.
/// A sender that lists seven fresh slot numbers in every answer must not make it hold more: the
/// newest signed list is the sender's live set, and a session of a slot it no longer lists ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sender_that_lists_fresh_slots_in_every_answer_never_makes_a_receiver_hold_more_than_eight()
 {
    let rig = rig(&["/alice/laptop", "/bob/phone"]).await;
    let (share, change) = public_with(&["/bob"], &[]);
    shared_space(&rig, share, change).await;
    let (alice, bob) = (&rig.nodes[0], &rig.nodes[1]);
    let mut listed: Vec<u16> = Vec::new();
    for round in 0..5u16 {
        listed = (0..8).map(|i| 10 + round * 10 + i).collect();
        for slot in &listed {
            take(alice, bob, *slot, &listed)
                .await
                .unwrap_or_else(|e| panic!("round {round} slot {slot}: {e:?}"));
        }
    }
    let held = bob.inner.chan.sessions.all();
    assert!(
        held.len() <= 8,
        "{} sessions held for one sender, space and mode after five renewals",
        held.len()
    );
    let mut slots: Vec<u16> = held.iter().map(|s| s.slot()).collect();
    slots.sort();
    assert_eq!(
        slots, listed,
        "what is held is what the newest answer lists"
    );
}

/// A renewal that no longer lists a slot ends its session: it is dropped from the store, and an
/// `Items` that took it is told `AuthorEnded` (the others go on), as for an `END`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_renewal_that_does_not_list_a_slot_any_more_ends_it_and_the_items_are_told_author_ended()
{
    let w = wire(LinkConfig::default()).await;
    w.rig.nodes[1]
        .inner
        .chan
        .tick_paused
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let bob = w.bob();
    let bob_name = w.rig.nodes[1].name().clone();
    let (one, two) = (
        bob.held().open_slot(Latest).unwrap(),
        bob.held().open_slot(Latest).unwrap(),
    );
    let mut items = items_of(&w);
    w.join(Latest).await;
    eventually("carol holds both slots", || {
        w.carol().inner.chan.sessions.all().len() == 2
    })
    .await;
    for slot in [one, two] {
        bob.held()
            .emit_slot(slot, &n("/p"), X, EmitOptions::latest())
            .await
            .unwrap();
    }
    pump_until(&w, &mut items, |read| items_only(read).len() == 2).await;

    // Slot one is closed at the sender; its `END` stays on the link (nothing is pumped), so what
    // tells carol is her renewal of slot two, whose answer lists slot two alone.
    assert!(bob.held().close_slot(Latest, one));
    let renewed = w
        .carol()
        .inner
        .chan_ask_slot(&space(), &bob_name, Latest, Some(two))
        .await
        .expect("slot two is renewed");
    assert_eq!(renewed.terms().slots, vec![two]);
    let carol = &w.carol().inner.chan.sessions;
    assert!(
        carol
            .find_slot(&space(), &bob_name, Latest, one)
            .is_none_or(|s| s.ended().is_some()),
        "the session of the slot the answer no longer lists is still held"
    );
    let mut told = Vec::new();
    while let Some(Some(next)) = items.next().now_or_never() {
        told.push(next);
    }
    assert_eq!(
        told.iter()
            .filter_map(|r| r.as_ref().err())
            .collect::<Vec<_>>(),
        vec![&GetNotice::AuthorEnded {
            writer: bob_name,
            slot: one,
            reason: EndReason::Closed,
        }],
        "told at once, as the end of an author: {told:?}"
    );
}

/// The announce of `sender` over the space's sync group listing `slots` of `Latest`, as anyone may
/// forge it (it is unsigned).
fn forged_announce(sender: &Name, slots: &[u16]) -> Interest {
    let record = Announce {
        sender: sender.clone(),
        modes: vec![Latest],
        slots: vec![(Latest, slots.to_vec())],
        serves: Vec::new(),
    }
    .encode();
    let wire = InterestBuilder::new(chan_prefix(&sync_group_of(&space()).unwrap()))
        .lifetime(Duration::from_secs(1))
        .hop_limit(8)
        .app_parameters(record.to_vec())
        .build();
    Interest::decode(wire).expect("an announce is an Interest")
}

/// The announce is unsigned: what it lists is the stranger's. The asks it makes are throttled and
/// charged per (space, device, mode), never per slot the stranger names: a hundred announces
/// naming a vouched device with disjoint slot sets are one ask, and the slots the device really
/// has are learned from the signed answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forged_announces_with_disjoint_slot_sets_cost_one_ask_per_device_and_mode() {
    let rig = rig(&["/alice/laptop", "/bob/phone", "/carol/tablet"]).await;
    let (share, change) = public_with(&["/bob"], &["/carol"]);
    shared_space(&rig, share, change).await;
    let (alice, carol) = (&rig.nodes[0], &rig.nodes[2]);
    assert!(
        carol
            .inner
            .space_of(&space())
            .unwrap()
            .log
            .lock()
            .vouches(alice.name()),
        "the case needs a device the record vouches for"
    );
    let _listening = carol.inner.chan_listen(&space());
    for i in 0..100u16 {
        let slots: Vec<u16> = (0..8).map(|k| 1 + i * 8 + k).collect();
        carol
            .inner
            .chan_heard(&forged_announce(alice.name(), &slots));
    }
    let s = &carol.inner.chan.stats;
    assert_eq!(s.announces_heard.get(), 100);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        s.asked.get() <= 1,
        "{} asks for 100 forged announces of one device and mode",
        s.asked.get()
    );
    assert_eq!(s.announce_asks.get(), 1, "one announce made asks");
}

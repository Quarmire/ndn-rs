//! Author slots on the sender (docs/specs/channel.md §3.8, SHAPES-RING §4.4): one channel per
//! (space, mode, slot), each with its own id, key, sequence, receivers and re-keys; an ask names
//! the slot it wants and is told the others; a slot is opened by the device's holder and never
//! numbered twice; the announce lists the slots.

use std::sync::Arc;

use bytes::Bytes;
use futures::FutureExt;
use ndn_foundation_types::Name;
use ndn_packet::NackReason;

use super::items::Items;
use super::setup_tests::{
    ask_of, eventually, fetch, nacked, public_with, rig as new_rig, shared, signed_ask,
};
use super::verbs::{EmitError, EmitOptions, GetOptions, Kind, Select};
use super::wire::{Announce, Answer, ChannelMode, RefusalCode, RefusalRecord, SessionRecord};
use crate::node::Node;
use crate::node::tests::space;
use crate::space::MembersChange;
use crate::test_kit::n;

/// The answer to `asker`'s signed ask to `sender` for `slot` (`None`: no slot named).
async fn answer(asker: &Node, sender: &Node, mode: ChannelMode, slot: Option<u16>) -> Answer {
    let mut ask = ask_of(asker, mode);
    ask.slot = slot;
    let (wire, _) = signed_ask(asker, sender, &ask);
    let data = fetch(asker, wire)
        .await
        .expect("a signed answer, not a Nack");
    Answer::decode(data.content().unwrap().clone()).expect("an answer")
}

async fn session(
    asker: &Node,
    sender: &Node,
    mode: ChannelMode,
    slot: Option<u16>,
) -> SessionRecord {
    match answer(asker, sender, mode, slot).await {
        Answer::Session(session) => *session,
        Answer::Refusal(why) => panic!("a session was expected: {why:?}"),
    }
}

async fn refusal(
    asker: &Node,
    sender: &Node,
    mode: ChannelMode,
    slot: Option<u16>,
) -> RefusalRecord {
    match answer(asker, sender, mode, slot).await {
        Answer::Refusal(why) => why,
        Answer::Session(session) => panic!("a refusal was expected: slot {}", session.slot),
    }
}

fn drain(items: &mut Items) -> Vec<(u16, u64)> {
    let mut out = Vec::new();
    while let Some(Some(next)) = items.next().now_or_never() {
        let got = next.expect("items only");
        let Kind::Emitted(e) = got.kind else {
            panic!("an emission")
        };
        out.push((e.slot, e.seq));
    }
    out
}

fn emitted_only() -> GetOptions {
    GetOptions {
        kept: false,
        ..GetOptions::default()
    }
}

const BYTES: Bytes = Bytes::from_static(b"x");

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_slots_of_one_sender_are_two_channels_with_their_own_ids_keys_and_sequences() {
    let rig = new_rig(&["/alice/laptop"]).await;
    let (share, change) = public_with(&[], &[]);
    let heap = shared(&rig, share, change).await;
    let alice = &rig.nodes[0];
    let mut items = heap
        .get(Select::Prefix(Name::root()), emitted_only())
        .unwrap();

    heap.emit(&n("/p0"), BYTES, EmitOptions::latest())
        .await
        .unwrap();
    let one = heap.held().open_slot(ChannelMode::Latest).unwrap();
    let two = heap.held().open_slot(ChannelMode::Latest).unwrap();
    assert_eq!((one, two), (1, 2), "the holder numbers from 1");
    for (slot, path) in [(1, "/p1a"), (2, "/p2"), (1, "/p1b")] {
        heap.held()
            .emit_slot(slot, &n(path), BYTES, EmitOptions::latest())
            .await
            .unwrap();
    }
    heap.emit(&n("/p0b"), BYTES, EmitOptions::latest())
        .await
        .unwrap();
    let mut seen = drain(&mut items);
    seen.sort();
    assert_eq!(
        seen,
        vec![(0, 1), (0, 2), (1, 1), (1, 2), (2, 1)],
        "each slot counts its own sequence from 1: (slot, seq) is the identity"
    );

    let table = &alice.inner.chan.channels;
    let sends: Vec<_> = (0..=2)
        .map(|slot| table.current(&space(), ChannelMode::Latest, slot))
        .collect();
    let sends: Vec<_> = sends.into_iter().map(|s| s.expect("a channel")).collect();
    for a in 0..3 {
        for b in a + 1..3 {
            assert_ne!(
                sends[a].id, sends[b].id,
                "slots {a} and {b} have their own id"
            );
            assert_ne!(
                sends[a].frame_key.expose(),
                sends[b].frame_key.expose(),
                "slots {a} and {b} have their own key"
            );
        }
    }
    let senders: Vec<_> = (0..=2)
        .map(|slot| {
            alice
                .inner
                .chan
                .tx
                .get(&space(), ChannelMode::Latest, slot)
                .expect("a sender")
        })
        .collect();
    assert!(!Arc::ptr_eq(&senders[0], &senders[1]));
    assert!(!Arc::ptr_eq(&senders[1], &senders[2]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ask_for_slot_two_is_answered_with_slot_two_and_lists_the_siblings() {
    let rig = new_rig(&["/alice/laptop", "/bob/phone"]).await;
    let (share, change) = public_with(&["/bob"], &[]);
    let heap = shared(&rig, share, change).await;
    let (alice, bob) = (&rig.nodes[0], &rig.nodes[1]);
    heap.emit(&n("/p"), BYTES, EmitOptions::latest())
        .await
        .unwrap();
    heap.held().open_slot(ChannelMode::Latest).unwrap();
    heap.held().open_slot(ChannelMode::Latest).unwrap();
    let table = &alice.inner.chan.channels;
    let space = space();

    let got = session(bob, alice, ChannelMode::Latest, Some(2)).await;
    let channel_of = |slot| table.current(&space, ChannelMode::Latest, slot).unwrap().id;
    assert_eq!((got.slot, got.slots.clone()), (2, vec![0, 1, 2]));
    assert_eq!(
        got.id,
        channel_of(2),
        "the session is the slot's own channel"
    );
    // Only the channel asked for took the receiver.
    let held = |slot| table.receiver_count(&space, ChannelMode::Latest, slot);
    assert_eq!((held(0), held(1), held(2)), (0, 0, 1));
    // The others are asked in their own right, each its own id.
    let first = session(bob, alice, ChannelMode::Latest, Some(1)).await;
    assert_eq!((first.slot, first.id), (1, channel_of(1)));
    assert_ne!(first.id, got.id);
    assert_eq!((held(0), held(1), held(2)), (0, 1, 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ask_without_a_slot_is_answered_with_the_lowest_live_slot_and_makes_slot_zero_when_none_is_live()
 {
    // None live: the ask makes slot 0, as it always did.
    let rig = new_rig(&["/alice/laptop", "/bob/phone"]).await;
    let (share, change) = public_with(&["/bob"], &[]);
    let heap = shared(&rig, share, change).await;
    let (alice, bob) = (&rig.nodes[0], &rig.nodes[1]);
    let space = space();
    let made = session(bob, alice, ChannelMode::Latest, None).await;
    assert_eq!((made.slot, made.slots), (0, vec![0]));
    assert!(
        alice
            .inner
            .chan
            .channels
            .current(&space, ChannelMode::Latest, 0)
            .is_some()
    );
    // A new slot is the next number, and the lowest live is still 0.
    assert_eq!(heap.held().open_slot(ChannelMode::Latest).unwrap(), 1);
    let low = session(bob, alice, ChannelMode::Latest, None).await;
    assert_eq!((low.slot, low.slots), (0, vec![0, 1]));

    // Slot 0 not live while apps' slots are: the lowest live is 1, and an ask that names 0 is
    // refused (nothing makes slot 0 behind a live slot's back).
    let rig = new_rig(&["/alice/laptop", "/bob/phone"]).await;
    let (share, change) = public_with(&["/bob"], &[]);
    let heap = shared(&rig, share, change).await;
    let (alice, bob) = (&rig.nodes[0], &rig.nodes[1]);
    assert_eq!(heap.held().open_slot(ChannelMode::Latest).unwrap(), 1);
    assert_eq!(heap.held().open_slot(ChannelMode::Latest).unwrap(), 2);
    let low = session(bob, alice, ChannelMode::Latest, None).await;
    assert_eq!((low.slot, low.slots), (1, vec![1, 2]));
    let none = refusal(bob, alice, ChannelMode::Latest, Some(0)).await;
    assert_eq!(none.code, RefusalCode::NoSuchSlot);
    assert!(
        alice
            .inner
            .chan
            .channels
            .current(&space, ChannelMode::Latest, 0)
            .is_none()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ask_for_a_slot_that_is_not_live_is_a_signed_refusal_after_judging_and_a_stranger_learns_nothing()
 {
    let rig = new_rig(&["/alice/laptop", "/bob/phone", "/dave/pc"]).await;
    let (share, change) = public_with(&["/bob"], &[]);
    let heap = shared(&rig, share, change).await;
    let (alice, bob, dave) = (&rig.nodes[0], &rig.nodes[1], &rig.nodes[2]);
    heap.emit(&n("/p"), BYTES, EmitOptions::latest())
        .await
        .unwrap();
    heap.held().open_slot(ChannelMode::Latest).unwrap();

    let why = refusal(bob, alice, ChannelMode::Latest, Some(5)).await;
    assert_eq!(why.code, RefusalCode::NoSuchSlot);
    assert!(
        why.text.contains("no author slot 5") && why.text.contains("without a slot"),
        "it says why and what to do: {}",
        why.text
    );
    assert!(why.retry_ms > 0, "it says when to ask again");
    // Refusing took no place in any channel.
    let space = space();
    for slot in [0, 1] {
        assert_eq!(
            alice
                .inner
                .chan
                .channels
                .receiver_count(&space, ChannelMode::Latest, slot),
            0
        );
    }
    // A device the space does not list is Nacked as it always was, whatever slot it names: it is
    // told nothing of the sender's slots.
    for slot in [Some(1), Some(5), None] {
        let mut ask = ask_of(dave, ChannelMode::Latest);
        ask.slot = slot;
        let (wire, _) = signed_ask(dave, alice, &ask);
        assert!(
            nacked(fetch(dave, wire).await, NackReason::NoRoute),
            "{slot:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_ninth_slot_is_authors_full_a_closed_slot_is_not_numbered_again_and_the_others_go_on() {
    let rig = new_rig(&["/alice/laptop"]).await;
    let (share, change) = public_with(&[], &[]);
    let heap = shared(&rig, share, change).await;
    let alice = &rig.nodes[0];
    let space = space();
    let mode = ChannelMode::Latest;
    heap.emit(&n("/p"), BYTES, EmitOptions::latest())
        .await
        .unwrap();
    for want in 1..=7 {
        assert_eq!(heap.held().open_slot(mode).unwrap(), want);
    }
    // Slot 0 and seven apps are eight live slots.
    let full = heap.held().open_slot(mode).unwrap_err();
    assert!(
        matches!(&full, EmitError::TooLarge { what, max: 8, .. } if what.contains("AuthorsFull")),
        "{full:?}"
    );
    assert_eq!(full.next(), crate::error::NextStep::FixRequest);
    // Another mode has slots of its own.
    assert_eq!(heap.held().open_slot(ChannelMode::Reliable).unwrap(), 1);

    // Closing one frees a place but not its number.
    assert!(heap.held().close_slot(mode, 1));
    assert!(!heap.held().close_slot(mode, 1), "once");
    assert_eq!(heap.held().open_slot(mode).unwrap(), 8, "never reused");
    let table = &alice.inner.chan.channels;
    assert!(table.current(&space, mode, 1).is_none());
    assert!(table.current(&space, mode, 2).is_some(), "the others go on");
    let live = table
        .modes(&space)
        .into_iter()
        .find(|(m, _)| *m == mode)
        .unwrap()
        .1;
    assert_eq!(live, vec![0, 2, 3, 4, 5, 6, 7, 8]);
    // A closed slot, and one never opened, are not ready for an emission, and say so.
    for slot in [1u16, 40] {
        let why = heap
            .held()
            .emit_slot(slot, &n("/p"), BYTES, EmitOptions::latest())
            .await
            .unwrap_err();
        assert!(
            matches!(&why, EmitError::NotReady { why, .. } if why.contains("not open")),
            "{why:?}"
        );
    }
    // `Ask` is no mode of `emit`, so it has no author slots.
    assert!(matches!(
        heap.held().open_slot(ChannelMode::Ask),
        Err(EmitError::FixRequest { .. })
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_trust_removal_rekeys_every_slot_each_with_its_own_key() {
    let rig = new_rig(&["/alice/laptop", "/bob/phone", "/carol/tablet"]).await;
    let (share, change) = public_with(&["/bob"], &["/carol"]);
    let heap = shared(&rig, share, change).await;
    let (alice, bob, carol) = (&rig.nodes[0], &rig.nodes[1], &rig.nodes[2]);
    let space = space();
    let mode = ChannelMode::Latest;
    heap.emit(&n("/p"), BYTES, EmitOptions::latest())
        .await
        .unwrap();
    heap.held().open_slot(mode).unwrap();
    for asker in [bob, carol] {
        for slot in [0, 1] {
            let got = session(asker, alice, mode, Some(slot)).await;
            assert_eq!(got.slot, slot);
        }
    }
    let table = &alice.inner.chan.channels;
    let held = |slot| table.receiver_count(&space, mode, slot);
    assert_eq!((held(0), held(1)), (2, 2));
    let before: Vec<_> = (0..=1)
        .map(|slot| table.current(&space, mode, slot).unwrap())
        .collect();

    heap.change(MembersChange {
        remove: vec![n("/bob")],
        ..MembersChange::default()
    })
    .await
    .unwrap();
    eventually("every slot is re-keyed and bob dropped from each", || {
        (0..=1).all(|slot| {
            table
                .current(&space, mode, slot)
                .is_some_and(|k| k.key_epoch >= 1)
                && held(slot) == 1
        })
    })
    .await;
    let after: Vec<_> = (0..=1)
        .map(|slot| table.current(&space, mode, slot).unwrap())
        .collect();
    for slot in 0..=1 {
        assert_eq!(
            after[slot].id, before[slot].id,
            "the same channel, a new key"
        );
        assert_ne!(
            after[slot].frame_key.expose(),
            before[slot].frame_key.expose(),
            "slot {slot} has a new key"
        );
    }
    assert_ne!(
        after[0].frame_key.expose(),
        after[1].frame_key.expose(),
        "each slot has its own new key"
    );
    assert_eq!(
        table
            .receivers(&space)
            .into_iter()
            .map(|(_, slot, device, _)| (slot, device))
            .collect::<Vec<_>>(),
        vec![(0, carol.name().clone()), (1, carol.name().clone())],
        "carol, who still stands, is a receiver of each slot"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_announce_lists_the_live_slots_of_a_mode_and_none_when_slot_zero_is_alone() {
    let rig = new_rig(&["/alice/laptop"]).await;
    let (share, change) = public_with(&[], &[]);
    let heap = shared(&rig, share, change).await;
    let alice = &rig.nodes[0];
    let space = space();
    heap.emit(&n("/p"), BYTES, EmitOptions::latest())
        .await
        .unwrap();
    let announce = |alice: &Node| {
        let (_, record) = alice.inner.announce_record(&space).expect("an announce");
        let announce = Announce::decode(record.clone()).unwrap();
        (announce, record)
    };
    // Slot 0 alone: the announce is what it always was.
    let (alone, record) = announce(alice);
    assert!(alone.slots.is_empty(), "{alone:?}");
    assert_eq!(
        record,
        Announce {
            slots: Vec::new(),
            ..alone.clone()
        }
        .encode()
    );
    assert_eq!(alone.slots_of(ChannelMode::Latest), vec![0]);

    heap.held().open_slot(ChannelMode::Latest).unwrap();
    heap.held().open_slot(ChannelMode::Latest).unwrap();
    heap.emit(&n("/p"), BYTES, EmitOptions::reliable())
        .await
        .unwrap();
    let (listed, _) = announce(alice);
    assert_eq!(listed.slots_of(ChannelMode::Latest), vec![0, 1, 2]);
    assert_eq!(
        listed.slots_of(ChannelMode::Reliable),
        vec![0],
        "a mode with slot 0 alone lists none"
    );
    assert_eq!(listed.slots.len(), 1);
}

/// Slot 0 is counted live while it is absent: with every app slot the sender may open already
/// open, the node's own first emission still makes slot 0, the session is still answerable and
/// the announce decodes (a ninth slot would make the session unencodable and every hearer reject
/// the announce, with the other modes in it).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_slots_leave_the_node_its_own_so_its_first_emit_stays_answerable_and_announced() {
    use super::wire::SLOTS_MAX;
    let rig = new_rig(&["/alice/laptop", "/bob/phone"]).await;
    let (share, change) = public_with(&["/bob"], &[]);
    let heap = shared(&rig, share, change).await;
    let (alice, bob) = (&rig.nodes[0], &rig.nodes[1]);
    let mode = ChannelMode::Latest;
    let mut opened = 0;
    for _ in 0..SLOTS_MAX {
        if heap.held().open_slot(mode).is_ok() {
            opened += 1;
        }
    }
    assert_eq!(
        opened,
        SLOTS_MAX - 1,
        "slot 0 is absent and is one of the eight"
    );
    heap.emit(&n("/p"), BYTES, EmitOptions::latest())
        .await
        .expect("the node's own channel is made");

    let record = session(bob, alice, mode, None).await;
    assert_eq!(record.slot, 0, "slot 0 is the lowest live slot");
    assert_eq!(record.slots.len(), SLOTS_MAX, "{:?}", record.slots);
    let (_, announced) = alice.inner.announce_record(&space()).expect("an announce");
    let announced = Announce::decode(announced).expect("the announce decodes");
    assert_eq!(announced.slots_of(mode), record.slots);
}

/// A closed channel leaves nothing behind in the sender's table: churning author slots (65,535
/// numbers per space and mode) must not grow `Tx`, nor the work of every maintenance pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closing_slots_leaves_no_sender_entry_behind() {
    let rig = new_rig(&["/alice/laptop"]).await;
    let (share, change) = public_with(&[], &[]);
    let heap = shared(&rig, share, change).await;
    let alice = &rig.nodes[0];
    let mode = ChannelMode::Latest;
    heap.emit(&n("/p"), BYTES, EmitOptions::latest())
        .await
        .unwrap();
    let tx = &alice.inner.chan.tx;
    let own = tx.all().len();
    assert_eq!(own, 1, "the node's own sender");
    for _ in 0..3 {
        let slots: Vec<u16> = (0..4)
            .map(|_| heap.held().open_slot(mode).unwrap())
            .collect();
        for slot in &slots {
            heap.held()
                .emit_slot(*slot, &n("/p"), BYTES, EmitOptions::latest())
                .await
                .unwrap();
        }
        assert_eq!(tx.all().len(), own + 4, "a sender for each open slot");
        for slot in &slots {
            assert!(heap.held().close_slot(mode, *slot));
        }
        alice.inner.chan_tick(crate::rt::Instant::now()).await;
        assert_eq!(
            tx.all().len(),
            own,
            "the senders of the slots closed were left in Tx"
        );
    }
    // The node's own channel goes on: its sender is still the one held.
    heap.emit(&n("/q"), BYTES, EmitOptions::latest())
        .await
        .unwrap();
    assert_eq!(tx.all().len(), own);
}

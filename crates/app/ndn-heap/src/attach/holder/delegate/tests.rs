//! What the holder keeps for a delegated channel, held to its invariants with the locks the
//! tests take themselves: the connection's record of its channels and the live table agree
//! whenever the connection's `st` is free (a teardown that reads one and sweeps the other leaks
//! the difference), and the signature is the last step, taken with the channel's own state
//! looked at again.

use std::time::Duration;

use ndn_transport::SideKind;

use crate::attach::auth::Right;
use crate::attach::error_map::CkptReason;
use crate::attach::holder_delegate_tests::{Signed, frame, limits, request, ringed, sign};
use crate::attach::holder_kit::eventually;
use crate::attach::limits::DelegateLimits;
use crate::attach::limits::DispatcherLimits;
use crate::attach::wire::{ChanClose, ChanOpen, Record, Secret};
use crate::chan::channels::Asker;
use crate::chan::ring::frame_hash;
use crate::chan::wire::ChannelMode;
use crate::node::tests::space;
use crate::rt::Instant;
use crate::test_kit::n;

/// A connection that is lost between the record of a channel in its `st` and the channel's entry
/// in the live table leaks the channel: the teardown takes the ids from `st`, finds none of them
/// live, and nothing ever ends it (its slot, its place, the relay binding and `K` stay). The
/// test holds the live table, as the thread that is between the two does, and looks at `st`
/// whenever it can take it: it never says a channel the live table lacks.
// (the test holds the live table across awaits on purpose: it is the thread in the window)
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_channel_is_in_the_live_table_whenever_the_connections_record_says_it_is() {
    let t = ringed(limits()).await;
    t.grant("a", Right::Write);
    let a = t.bed.rig.attach("a");
    let (first, _ring) = t.opened(&a.app, "/ring/1").await;
    let delegate = t.bed.rig.dispatcher.delegate().expect("R9 is enabled");
    let conn = delegate
        .issued(first.id)
        .and_then(|i| i.conn.upgrade())
        .expect("the channel's connection is up");

    // The second open is made to wait for the live table.
    let (ring, offered) = t.ring("/ring/2").await;
    let live = delegate.live.lock();
    let req = a.app.req();
    a.app
        .send(Record::ChanOpen(ChanOpen {
            req,
            space: space(),
            mode: ChannelMode::Latest,
            ring_name: ring,
            ring_secret: Secret(offered.secret),
            relay_secret: Secret(offered.relay_secret),
            frame_max: 1200,
        }))
        .await;
    let until = std::time::Instant::now() + Duration::from_millis(800);
    while std::time::Instant::now() < until {
        if let Some(st) = conn.st.try_lock_for(Duration::from_millis(5)) {
            assert!(
                st.channels.len() <= live.len(),
                "the connection's record holds {} channels and the live table {}: a connection \
                 lost now ends the first and never finds the second",
                st.channels.len(),
                live.len()
            );
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    drop(live);
    let answer = a.app.answer_of(req).await.record;
    assert!(matches!(answer, Record::ChanOpened(_)), "{answer:?}");
    assert_eq!(delegate.live_count(), 2);
    assert_eq!(conn.st.lock().channels.len(), 2);
}

/// A holder whose witnessed app `w` may wait for its frames up to ten seconds.
async fn witnessing() -> crate::attach::holder_delegate_tests::Ringed {
    let t = ringed(DispatcherLimits {
        delegate: Some(DelegateLimits {
            witness_wait: Duration::from_secs(10),
            ..DelegateLimits::default()
        }),
        ..limits()
    })
    .await;
    t.bed.rig.auth.witnessed.lock().insert("w".into());
    t.grant("w", Right::Write);
    t
}

/// A `CHAN_CLOSE` that lands after the request was judged, and after the witness wait, and
/// before it is signed leaves no signature for a closed channel: the last step looks at the
/// channel again. (The request is held at the last step by the test, which holds the channel's
/// signing state as the thread that is in that window does.)
// (the test holds the channel's signing state across awaits on purpose, as the thread in the
// window does)
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_checkpoint_is_not_signed_for_a_channel_closed_since_it_was_judged() {
    let t = witnessing().await;
    let w = t.bed.rig.attach("w");
    let (o, ring) = t.opened(&w.app, "/ring/1").await;
    let delegate = t.bed.rig.dispatcher.delegate().expect("R9 is enabled");
    let issued = delegate.issued(o.id).expect("the channel is live");

    // The list names a frame the holder has not read yet: the request waits for it (and is
    // spawned off the connection's loop).
    let f1 = frame(o.id, 1, SideKind::Data, 1);
    let r = request(&w.app, o.id, 0, 0, 2, &[(1, frame_hash(&f1))], true);
    let req = r.req;
    w.app.send(Record::CkptSign(r)).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let hold = issued.signing.lock();
    ring.carrier.try_send_datagram(f1).unwrap();
    // The wait ends well and the request is at the signature, held there.
    tokio::time::sleep(Duration::from_millis(300)).await;
    w.app.send(Record::ChanClose(ChanClose { id: o.id })).await;
    eventually("the channel is closed", || delegate.live_count() == 0).await;
    drop(hold);

    match w.app.answer_of(req).await.record {
        Record::CkptRefused(refused) => assert_eq!(refused.reason, CkptReason::NotYours),
        other => panic!("a closed channel's checkpoint is not signed: {other:?}"),
    }
    assert_eq!(t.bed.rig.dispatcher.stats().ckpt_signed, 0);
}

/// The witness wait is up to `witness_wait`; a re-key that lands in it makes the epoch of the
/// message stale, and the signature is not given under the old key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_checkpoint_that_waited_for_the_witness_is_not_signed_under_a_key_replaced_meanwhile() {
    let t = ringed(DispatcherLimits {
        delegate: Some(DelegateLimits {
            witness_wait: Duration::from_secs(10),
            ..DelegateLimits::default()
        }),
        ..limits()
    })
    .await;
    t.bed.rig.auth.witnessed.lock().insert("w".into());
    t.grant("w", Right::Write);
    let w = t.bed.rig.attach("w");
    let (o, ring) = t.opened(&w.app, "/ring/1").await;
    assert!(o.witness);

    // The list names a frame the holder has not read yet: it waits for it.
    let f1 = frame(o.id, 1, SideKind::Data, 1);
    let r = request(&w.app, o.id, 0, 0, 2, &[(1, frame_hash(&f1))], true);
    let req = r.req;
    w.app.send(Record::CkptSign(r)).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    // A receiver is admitted and then no longer stands: the channel is re-keyed.
    let channels = &t.bed.node.inner.chan.channels;
    let (device, person, key) = (n("/bob/phone"), n("/bob"), n("/bob/phone/KEY"));
    let asker = Asker {
        device: &device,
        person: &person,
        key: &key,
        wanted: 3600,
        new: false,
        stream: true,
        slot: Some(o.slot),
    };
    channels
        .admit(
            &space(),
            ChannelMode::Latest,
            &asker,
            None,
            (0, 0),
            Instant::now(),
        )
        .unwrap();
    channels.rejudged(&space(), (1, 1), None, Instant::now(), |_, _| false);
    // Now the frame arrives, and the wait ends well.
    ring.carrier.try_send_datagram(f1).unwrap();

    match w.app.answer_of(req).await.record {
        Record::CkptRefused(refused) => assert_eq!(refused.reason, CkptReason::EpochStale),
        other => panic!("a message under a replaced key is not signed: {other:?}"),
    }
    // The message under the key in force is signed.
    let again = request(
        &w.app,
        o.id,
        1,
        0,
        2,
        &[(1, frame_hash(&frame(o.id, 1, SideKind::Data, 1)))],
        true,
    );
    assert!(matches!(sign(&w.app, again).await, Signed::Yes(_)));
}

/// `S_AUTHOR` is keyed by the holder: what a receiver holds, the channel id and the commitment,
/// is not enough to confirm a guess of the app's name, by hashing a list of names or otherwise.
/// (A test cannot prove a MAC secure: it asserts the construction, that the value depends on a
/// secret nobody else has, and that the unkeyed hash the attack needs is not the value.)
#[test]
fn the_author_commitment_depends_on_the_holders_secret_and_the_channel() {
    use sha2::{Digest, Sha256};

    let (one, two) = (
        super::Delegate::new(DelegateLimits::default()),
        super::Delegate::new(DelegateLimits::default()),
    );
    // How an app is known (a byte), then its name.
    let app = |name: &str| {
        let mut id = vec![1u8];
        id.extend_from_slice(name.as_bytes());
        id
    };
    let id = 0x1122_3344_5566_7788u64;
    let value = one.commit(id, &app("notes"));
    assert_eq!(
        value,
        one.commit(id, &app("notes")),
        "the holder recomputes it"
    );
    assert_ne!(
        value,
        two.commit(id, &app("notes")),
        "two holders give two values for one channel id and app"
    );
    assert_ne!(
        value,
        one.commit(id + 1, &app("notes")),
        "one app's channels share no value"
    );
    assert_ne!(
        value,
        one.commit(id, &app("editor")),
        "another app's differs"
    );

    // The attack: hash the channel id with each name of a list and compare. Unkeyed, the right
    // name confirms itself; keyed, no name does.
    let unkeyed = |name: &str| -> [u8; 16] {
        let mut hash = Sha256::new();
        hash.update(b"ndn-channel/author/1");
        hash.update(id.to_be_bytes());
        hash.update(app(name));
        let mut out = [0u8; 16];
        out.copy_from_slice(&hash.finalize()[..16]);
        out
    };
    for name in ["editor", "notes", "health", "mail", "calendar"] {
        assert_ne!(
            value,
            unkeyed(name),
            "the value of a channel of `notes` is the unkeyed hash of a name: a receiver finds \
             the app by hashing candidates"
        );
    }
}

/// Witness mode narrows the framing attack and used to leave its last step: the holder signs a
/// list it compared, and the app then writes a frame **inside** the signed range (a second frame
/// at a sequence under `K`) before its checkpoint frame, which receivers read as a frame the
/// checkpoint does not list. A frame the witness reads below its signed floor is the app lying:
/// the channel ends (`CHAN_END`, 165), the relay is unbound, it is counted, and nothing more is
/// signed for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_frame_inside_a_signed_range_ends_the_channel_and_nothing_more_is_signed() {
    let t = witnessing().await;
    let w = t.bed.rig.attach("w");
    let (o, ring) = t.opened(&w.app, "/ring/1").await;
    let (f1, f2) = (
        frame(o.id, 1, SideKind::Data, 1),
        frame(o.id, 2, SideKind::Data, 2),
    );
    ring.carrier.try_send_datagram(f1.clone()).unwrap();
    ring.carrier.try_send_datagram(f2.clone()).unwrap();
    let list = [(1u64, frame_hash(&f1)), (2, frame_hash(&f2))];
    let r = request(&w.app, o.id, 0, 0, 3, &list, true);
    assert!(
        matches!(sign(&w.app, r).await, Signed::Yes(_)),
        "the list is signed"
    );
    assert_eq!(t.bed.rig.dispatcher.stats().witness_lies, 0);

    // The lie: another frame at sequence 2, inside the range just signed.
    ring.carrier
        .try_send_datagram(frame(o.id, 2, SideKind::Data, 9))
        .unwrap();
    let end = loop {
        let record = tokio::time::timeout(Duration::from_secs(5), w.app.recv())
            .await
            .expect("the holder ends the channel the app lied on");
        if let Record::ChanEnd(end) = record {
            break end;
        }
    };
    assert_eq!((end.id, end.reason.number()), (o.id, 165));
    assert!(
        end.text.as_deref().unwrap_or("").contains("signed"),
        "{:?}",
        end.text
    );
    eventually("the relay is unbound", || {
        t.host
            .relay_unbinds
            .load(std::sync::atomic::Ordering::SeqCst)
            == 1
    })
    .await;
    assert_eq!(t.bed.rig.dispatcher.stats().witness_lies, 1);
    assert_eq!(t.bed.rig.dispatcher.delegate().unwrap().live_count(), 0);
    // Nothing more is signed for it.
    let again = request(&w.app, o.id, 0, 3, 4, &[], true);
    assert_eq!(
        crate::attach::holder_delegate_tests::reason(sign(&w.app, again).await),
        CkptReason::NotYours
    );
    assert_eq!(t.bed.rig.dispatcher.stats().ckpt_signed, 1);
}

/// The holder's own witness attach is not a receiver that came: it goes through the seam that
/// says so (`CarrierHost::attach_witness`), which a host whose rings count attaches as receivers
/// does not count (ndn-ext: `RingRole::Witness`). Through `attach_ring` it paid the welcome
/// gate's credit for the first remote receiver, whose welcome was then written before its route
/// was up and dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_holders_witness_attaches_through_the_witness_seam_and_a_plain_channel_attaches_nothing()
 {
    use std::sync::atomic::Ordering;

    let t = witnessing().await;
    t.grant("p", Right::Write);
    let plain = t.bed.rig.attach("p");
    let (_o, _ring) = t.opened(&plain.app, "/ring/plain").await;
    assert_eq!(t.host.witness_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        t.host.attach_calls.load(Ordering::SeqCst),
        0,
        "no witness: no attach"
    );
    let w = t.bed.rig.attach("w");
    let (o, _ring) = t.opened(&w.app, "/ring/w").await;
    assert!(o.witness);
    assert_eq!(t.host.witness_calls.load(Ordering::SeqCst), 1);
}

/// A lane that lags is not a lie. The holder's compare of a range waits for a frame the list
/// names and has not read (`ListDiffers` at the end of the wait), the app skips the range and has
/// the next one signed, and then the lagging lane reads the skipped range's frame: it lies in a
/// range no signature covers, which receivers read as unchecked, so it is no framing and the
/// channel is not ended. (A frame inside a range that *was* signed still ends it:
/// `a_frame_inside_a_signed_range_ends_the_channel_and_nothing_more_is_signed`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lagging_lane_reading_a_skipped_range_after_a_later_range_was_signed_ends_nothing() {
    let t = ringed(DispatcherLimits {
        delegate: Some(DelegateLimits {
            witness_wait: Duration::from_millis(300),
            ..DelegateLimits::default()
        }),
        ..limits()
    })
    .await;
    t.bed.rig.auth.witnessed.lock().insert("w".into());
    t.grant("w", Right::Write);
    let w = t.bed.rig.attach("w");
    let (o, ring) = t.opened(&w.app, "/ring/1").await;
    let delegate = t.bed.rig.dispatcher.delegate().expect("R9 is enabled");
    let frames: Vec<_> = (1..=7u64)
        .map(|s| frame(o.id, s, SideKind::Data, s as u8))
        .collect();
    let list = |seqs: &[u64]| -> Vec<(u64, [u8; crate::chan::ring::HASH_LEN])> {
        seqs.iter()
            .map(|s| (*s, frame_hash(&frames[*s as usize - 1])))
            .collect()
    };
    // Frames 1 and 2 are read; frame 3 is on the lagging lane: not read yet.
    for s in [1, 2] {
        ring.carrier
            .try_send_datagram(frames[s as usize - 1].clone())
            .unwrap();
    }
    let first = request(&w.app, o.id, 0, 0, 4, &list(&[1, 2, 3]), true);
    assert_eq!(
        crate::attach::holder_delegate_tests::reason(sign(&w.app, first).await),
        CkptReason::ListDiffers,
        "the compare waits for frame 3 and gives it up"
    );
    // The app skips [0, 4) and has [4, 6) signed.
    for s in [4, 5] {
        ring.carrier
            .try_send_datagram(frames[s as usize - 1].clone())
            .unwrap();
    }
    let next = request(&w.app, o.id, 0, 4, 6, &list(&[4, 5]), true);
    assert!(matches!(sign(&w.app, next).await, Signed::Yes(_)));
    // Now the lagging lane reads frame 3, inside the skipped range.
    ring.carrier.try_send_datagram(frames[2].clone()).unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(delegate.live_count(), 1, "the channel is not ended");
    assert_eq!(t.bed.rig.dispatcher.stats().witness_lies, 0);
    // And it goes on: the next range is signed.
    ring.carrier.try_send_datagram(frames[5].clone()).unwrap();
    let after = request(&w.app, o.id, 0, 6, 7, &list(&[6]), true);
    assert!(matches!(sign(&w.app, after).await, Signed::Yes(_)));
}

/// The node ends a channel (the holder closing, a trust that moved, the writer dropped) between
/// the moment `open_remote` made it and the moment the open records it. The end finds no live
/// entry to finish, and the open used to record a channel the node no longer has: a zombie that
/// holds the app's place, the relay binding and `K` until the connection ends. The open is
/// refused, saying why, and nothing is kept. (The open is paused between the two steps, by
/// `Delegate::recording_gate`, and the node's channels are ended meanwhile.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_channel_the_node_ended_before_the_open_recorded_it_is_refused_not_kept() {
    let t = ringed(limits()).await;
    t.grant("a", Right::Write);
    let a = t.bed.rig.attach("a");
    let (first, _ring) = t.opened(&a.app, "/ring/1").await;
    let delegate = t.bed.rig.dispatcher.delegate().expect("R9 is enabled");
    let conn = delegate
        .issued(first.id)
        .and_then(|i| i.conn.upgrade())
        .expect("the channel's connection is up");

    let (ring, offered) = t.ring("/ring/2").await;
    let gate = std::sync::Arc::new(crate::attach::holder::delegate::RecordingGate {
        reached: tokio::sync::Notify::new(),
        go: tokio::sync::Notify::new(),
    });
    *delegate.recording_gate.lock() = Some(std::sync::Arc::clone(&gate));
    let req = a.app.req();
    a.app
        .send(Record::ChanOpen(ChanOpen {
            req,
            space: space(),
            mode: ChannelMode::Latest,
            ring_name: ring,
            ring_secret: Secret(offered.secret),
            relay_secret: Secret(offered.relay_secret),
            frame_max: 1200,
        }))
        .await;
    // The node made the second channel; the open waits before recording it.
    tokio::time::timeout(Duration::from_secs(10), gate.reached.notified())
        .await
        .expect("the open reached the pause");
    let channels = &t.bed.node.inner.chan.channels;
    assert!(
        channels
            .modes(&space())
            .iter()
            .any(|(mode, slots)| *mode == ChannelMode::Latest && slots.len() == 2),
        "the node holds both channels"
    );
    // The node ends everything it sends on, the second channel among it.
    t.bed.node.inner.chan_end_all().await;
    gate.go.notify_one();

    match a.app.answer_of(req).await.record {
        Record::Refused(refused) => assert!(
            refused.text.as_deref().unwrap_or("").contains("clos"),
            "{refused:?}"
        ),
        other => panic!("a channel the node ended is not opened: {other:?}"),
    }
    eventually("nothing is kept", || delegate.live_count() == 0).await;
    assert_eq!(
        conn.st.lock().channels.len(),
        0,
        "the connection holds none"
    );
    // The place the open took is given back: the app opens again where it can (a fresh node
    // table refuses, the holder having closed it, but not for want of a place).
    assert_eq!(t.bed.rig.dispatcher.stats().channels, 0);
}

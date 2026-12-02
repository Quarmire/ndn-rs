//! The seam's promises (SHAPES-ATTACH §3.2), checked on the in-memory loopback: the ring's back
//! pressure, cancel safety, the blob window and the atomic pair, and what a lost link tells.

use std::sync::Arc;

use bytes::Bytes;
use futures::FutureExt;

use super::link::{
    AttachLink, BLOB_WINDOW, CloseWhy, LinkLost, LostWhy, PAYLOAD_MAX, Peer, RECORD_MAX,
    RING_SLOTS, Received, TrySend,
};
use super::test_kit::{HostileBlob, Loopback, pair, pair_with};
use crate::NextStep;

fn rec(i: usize) -> Bytes {
    Bytes::from(format!("rec{i}"))
}

fn blob_of(i: usize) -> Bytes {
    let mut v = (i as u64).to_be_bytes().to_vec();
    v.resize(8 + i % 13, i as u8);
    Bytes::from(v)
}

async fn next(link: &Loopback) -> Received {
    link.recv().await.expect("a record")
}

#[tokio::test]
async fn the_ring_holds_32_records_and_the_33rd_send_waits_for_a_recv() {
    let (a, b) = pair();
    for i in 0..RING_SLOTS {
        a.send(rec(i)).await.unwrap();
    }
    assert!(
        a.send(rec(RING_SLOTS)).now_or_never().is_none(),
        "the 33rd record must wait: the ring has 32 slots"
    );
    assert_eq!(next(&b).await.record, rec(0));
    a.send(rec(RING_SLOTS)).await.unwrap();
    for i in 1..=RING_SLOTS {
        assert_eq!(
            next(&b).await.record,
            rec(i),
            "FIFO, with the waiting one last"
        );
    }
}

#[tokio::test]
async fn a_dropped_send_wrote_nothing() {
    let (a, b) = pair();
    for i in 0..RING_SLOTS {
        a.send(rec(i)).await.unwrap();
    }
    // Both calls wait for room; the futures are dropped while waiting.
    assert!(a.send(rec(1000)).now_or_never().is_none());
    assert!(
        a.send_with_blob(rec(1001), blob_of(1001))
            .now_or_never()
            .is_none()
    );
    for i in 0..RING_SLOTS {
        let got = next(&b).await;
        assert_eq!(got.record, rec(i));
        assert!(got.blob.is_none());
    }
    assert!(
        b.recv().now_or_never().is_none(),
        "a dropped send left a record in the ring"
    );
    // The dropped blob call gave its window back: a full window of blobs still goes.
    for i in 0..BLOB_WINDOW {
        a.send_with_blob(rec(i), blob_of(i)).await.unwrap();
    }
}

#[tokio::test]
async fn a_dropped_recv_loses_no_record() {
    let (a, b) = pair();
    // A recv that waited and was dropped took nothing: a record sent meanwhile is still read.
    let mut waiting = Box::pin(b.recv());
    assert!(futures::poll!(waiting.as_mut()).is_pending());
    a.send(rec(1)).await.unwrap();
    drop(waiting);
    assert_eq!(next(&b).await.record, rec(1));
    assert!(b.recv().now_or_never().is_none());
}

#[tokio::test]
async fn at_most_eight_blobs_are_in_flight_and_the_ninth_waits_for_the_receiver_to_take_one() {
    let (a, b) = pair();
    for i in 0..BLOB_WINDOW {
        a.send_with_blob(rec(i), blob_of(i)).await.unwrap();
    }
    assert!(
        a.send_with_blob(rec(BLOB_WINDOW), blob_of(BLOB_WINDOW))
            .now_or_never()
            .is_none(),
        "the ninth blob must wait for the window"
    );
    // Plain records are not held up by the blob window.
    a.send(rec(77)).await.unwrap();
    let first = next(&b).await;
    assert_eq!(first.record, rec(0));
    let blob = first.blob.expect("the record was sent with a blob");
    assert_eq!(blob.as_slice(), &blob_of(0)[..]);
    assert_eq!(blob.len(), blob_of(0).len());
    assert_eq!(blob.into_bytes(), blob_of(0));
    a.send_with_blob(rec(BLOB_WINDOW), blob_of(BLOB_WINDOW))
        .await
        .unwrap();
}

#[tokio::test]
async fn recv_returns_a_blob_iff_the_sender_used_send_with_blob() {
    let (a, b) = pair();
    a.send(rec(1)).await.unwrap();
    a.send_with_blob(rec(2), blob_of(2)).await.unwrap();
    a.send_with_blob(rec(3), Bytes::new()).await.unwrap();
    assert!(next(&b).await.blob.is_none());
    assert_eq!(next(&b).await.blob.unwrap().as_slice(), &blob_of(2)[..]);
    let empty = next(&b).await.blob.expect("an empty blob is still a blob");
    assert!(empty.is_empty());
}

#[tokio::test]
async fn a_send_with_blob_pair_never_mispairs_under_concurrent_senders() {
    const SENDERS: usize = 8;
    const ROUNDS: usize = 125;
    let (a, b) = pair();
    let a = Arc::new(a);
    let mut tasks = Vec::new();
    for s in 0..SENDERS {
        let a = a.clone();
        tasks.push(tokio::spawn(async move {
            for r in 0..ROUNDS {
                let i = s * ROUNDS + r;
                // Every third record is plain, so blobs and plain records interleave.
                if i.is_multiple_of(3) {
                    a.send(rec(i)).await.unwrap();
                } else {
                    a.send_with_blob(rec(i), blob_of(i)).await.unwrap();
                }
                if r.is_multiple_of(5) {
                    tokio::task::yield_now().await;
                }
            }
        }));
    }
    let mut seen = vec![false; SENDERS * ROUNDS];
    for n in 0..SENDERS * ROUNDS {
        let got = next(&b).await;
        let text = std::str::from_utf8(&got.record).unwrap();
        let i: usize = text.strip_prefix("rec").unwrap().parse().unwrap();
        assert!(
            !std::mem::replace(&mut seen[i], true),
            "record {i} arrived twice"
        );
        match got.blob {
            Some(blob) => {
                assert!(!i.is_multiple_of(3), "a plain record came with a blob");
                assert_eq!(
                    blob.as_slice(),
                    &blob_of(i)[..],
                    "record {i} took another record's blob"
                );
            }
            None => assert!(
                i.is_multiple_of(3),
                "a record sent with a blob arrived without it"
            ),
        }
        if n.is_multiple_of(7) {
            tokio::task::yield_now().await;
        }
    }
    for t in tasks {
        t.await.unwrap();
    }
    assert!(
        seen.iter().all(|s| *s),
        "1,000 rounds, every one delivered once"
    );
}

#[tokio::test]
async fn closing_ends_both_sides_and_closed_resolves_with_the_first_cause() {
    let (a, b) = pair();
    a.close(CloseWhy::Normal);
    assert_eq!(
        a.closed().await,
        LinkLost {
            why: LostWhy::Closed
        }
    );
    assert_eq!(
        b.closed().await,
        LinkLost {
            why: LostWhy::PeerClosed
        }
    );
    // Idempotent: a later close with another reason changes nothing.
    a.close(CloseWhy::Silent);
    b.close(CloseWhy::Protocol("late".into()));
    assert_eq!(a.closed().await.why, LostWhy::Closed);
    assert_eq!(b.closed().await.why, LostWhy::PeerClosed);
    assert_eq!(a.send(rec(1)).await.unwrap_err().why, LostWhy::Closed);
    assert_eq!(
        a.send_with_blob(rec(1), blob_of(1)).await.unwrap_err().why,
        LostWhy::Closed
    );
    assert_eq!(a.recv().await.unwrap_err().why, LostWhy::Closed);
    assert_eq!(b.recv().await.unwrap_err().why, LostWhy::PeerClosed);
}

#[tokio::test]
async fn a_close_with_a_reason_tells_the_closer_the_reason_and_the_peer_only_that_it_closed() {
    let (a, b) = pair();
    a.close(CloseWhy::Silent);
    assert_eq!(a.closed().await.why, LostWhy::Silent);
    assert_eq!(b.closed().await.why, LostWhy::PeerClosed);
    let (c, d) = pair();
    d.close(CloseWhy::Protocol(
        "a record of 9 octets is no record".into(),
    ));
    assert_eq!(
        d.closed().await.why,
        LostWhy::Protocol("a record of 9 octets is no record".into())
    );
    assert_eq!(c.closed().await.why, LostWhy::PeerClosed);
}

#[tokio::test]
async fn closed_waits_while_the_link_lives_and_a_pending_send_ends_with_the_loss() {
    let (a, b) = pair();
    assert!(a.closed().now_or_never().is_none());
    for i in 0..RING_SLOTS {
        a.send(rec(i)).await.unwrap();
    }
    let a = Arc::new(a);
    let waiting = {
        let a = a.clone();
        tokio::spawn(async move { a.send(rec(99)).await })
    };
    tokio::task::yield_now().await;
    b.close(CloseWhy::Normal);
    assert_eq!(waiting.await.unwrap().unwrap_err().why, LostWhy::PeerClosed);
}

#[tokio::test]
async fn dropping_an_end_is_a_loss_and_the_peer_still_reads_what_was_sent_first() {
    let (a, b) = pair();
    a.send(rec(1)).await.unwrap();
    a.send_with_blob(rec(2), blob_of(2)).await.unwrap();
    drop(a);
    assert_eq!(next(&b).await.record, rec(1));
    assert_eq!(next(&b).await.blob.unwrap().as_slice(), &blob_of(2)[..]);
    assert_eq!(b.recv().await.unwrap_err().why, LostWhy::PeerClosed);
    assert_eq!(b.closed().await.why, LostWhy::PeerClosed);
}

#[tokio::test]
async fn a_record_over_the_slot_is_protocol_and_closes_the_link() {
    let (a, b) = pair();
    a.send(Bytes::from(vec![0u8; RECORD_MAX])).await.unwrap();
    assert_eq!(next(&b).await.record.len(), RECORD_MAX);
    let lost = a
        .send(Bytes::from(vec![0u8; RECORD_MAX + 1]))
        .await
        .unwrap_err();
    assert!(matches!(lost.why, LostWhy::Protocol(_)), "{lost}");
    assert_eq!(b.closed().await.why, LostWhy::PeerClosed);
    assert_eq!(a.closed().await.why, lost.why);
}

#[tokio::test]
async fn a_blob_over_the_payload_limit_is_protocol_before_anything_is_sent() {
    let (a, b) = pair();
    let big = Bytes::from(vec![0u8; PAYLOAD_MAX as usize + 1]);
    let lost = a.send_with_blob(rec(1), big).await.unwrap_err();
    assert!(matches!(lost.why, LostWhy::Protocol(_)), "{lost}");
    assert_eq!(b.closed().await.why, LostWhy::PeerClosed);
}

#[tokio::test]
async fn a_hostile_blob_closes_the_link_on_the_receiving_side() {
    for hostile in [
        HostileBlob::Unsealed(blob_of(1)),
        HostileBlob::Missing,
        HostileBlob::Extra(blob_of(2)),
        HostileBlob::Oversize,
    ] {
        let name = format!("{hostile:?}");
        let (a, b) = pair();
        a.send_hostile(rec(1), hostile).await.unwrap();
        let lost = b.recv().await.map(|_| ()).unwrap_err();
        match &lost.why {
            LostWhy::Protocol(why) => assert!(!why.is_empty(), "{name} says nothing"),
            other => panic!("{name}: expected Protocol, got {other:?}"),
        }
        assert_eq!(b.closed().await, lost, "{name}");
        assert_eq!(a.closed().await.why, LostWhy::PeerClosed, "{name}");
        assert!(b.recv().await.is_err(), "{name}: the link stays closed");
    }
}

#[tokio::test]
async fn a_stalled_receiver_reads_nothing_until_it_is_released_and_back_pressure_reaches_the_sender()
 {
    let (a, b) = pair();
    b.stall_recv(true);
    for i in 0..RING_SLOTS {
        a.send(rec(i)).await.unwrap();
    }
    assert!(
        b.recv().now_or_never().is_none(),
        "a stalled end reads nothing"
    );
    assert!(
        a.send(rec(99)).now_or_never().is_none(),
        "the sender waits: the ring is full"
    );
    b.stall_recv(false);
    assert_eq!(next(&b).await.record, rec(0));
}

#[tokio::test]
async fn a_dropped_record_is_accepted_and_never_arrives() {
    let (a, b) = pair();
    a.drop_next_sends(1);
    a.send(rec(1)).await.unwrap();
    a.send(rec(2)).await.unwrap();
    assert_eq!(next(&b).await.record, rec(2));
    assert!(b.recv().now_or_never().is_none());
}

#[tokio::test]
async fn the_peer_is_fixed_for_the_links_life_and_the_link_is_dyn_compatible() {
    // The holder's end sees the app; the app's end sees the holder.
    let the_app = Peer {
        uid: 1000,
        pid: 4242,
        claimed: "editor".into(),
        flatpak: Some("org.example.Editor".into()),
    };
    let the_holder = Peer {
        uid: 1000,
        pid: 1,
        claimed: "holder".into(),
        flatpak: None,
    };
    let (a, b) = pair_with(the_app.clone(), the_holder.clone());
    let a: Arc<dyn AttachLink> = Arc::new(a);
    let b: Arc<dyn AttachLink> = Arc::new(b);
    assert_eq!(a.peer(), &the_app);
    assert_eq!(b.peer(), &the_holder);
    a.send(rec(1)).await.unwrap();
    assert_eq!(b.recv().await.unwrap().record, rec(1));
    assert_eq!(a.peer(), &the_app);
}

#[test]
fn a_silent_link_asks_for_a_restart_and_every_other_loss_for_a_retry() {
    for (why, step) in [
        (LostWhy::Silent, NextStep::FixLocal),
        (LostWhy::PeerClosed, NextStep::RetryLater),
        (LostWhy::Protocol("x".into()), NextStep::RetryLater),
        (LostWhy::Closed, NextStep::RetryLater),
    ] {
        let lost = LinkLost { why };
        assert_eq!(lost.next(), step);
        assert!(
            lost.to_string().len() > 30,
            "{lost} says why and what to do"
        );
    }
}

#[test]
fn a_blob_is_read_in_place_and_turns_into_bytes_without_a_copy() {
    let owner = vec![7u8; 100];
    let ptr = owner.as_ptr();
    let blob = super::test_kit::blob_of(owner);
    assert_eq!(blob.len(), 100);
    assert_eq!(blob.as_slice().as_ptr(), ptr);
    let bytes = blob.into_bytes();
    assert_eq!(bytes.as_ptr(), ptr);
}

#[tokio::test]
async fn try_send_wrote_all_or_nothing() {
    let (a, b) = pair();
    for i in 0..RING_SLOTS {
        a.try_send(rec(i)).expect("the ring has room");
    }
    match a.try_send(rec(99)) {
        Err(TrySend::Full(back)) => assert_eq!(back, rec(99), "the record comes back whole"),
        other => panic!("a full ring gives the record back: {other:?}"),
    }
    for i in 0..RING_SLOTS {
        assert_eq!(next(&b).await.record, rec(i));
    }
    assert!(
        b.recv().now_or_never().is_none(),
        "the refused record is not in the ring"
    );
    a.try_send(rec(100)).expect("room again");
    assert_eq!(next(&b).await.record, rec(100));

    match a.try_send(Bytes::from(vec![0; RECORD_MAX + 1])) {
        Err(TrySend::Lost(LinkLost {
            why: LostWhy::Protocol(_),
        })) => {}
        other => panic!("a record over RECORD_MAX closes the link: {other:?}"),
    }
    let (a, b) = pair();
    b.close(CloseWhy::Normal);
    match a.try_send(rec(1)) {
        Err(TrySend::Lost(LinkLost {
            why: LostWhy::PeerClosed,
        })) => {}
        other => panic!("a lost link says so: {other:?}"),
    }
}

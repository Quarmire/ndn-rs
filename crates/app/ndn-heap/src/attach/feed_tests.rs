//! The queue between the reader task and the kept feed of an attached `get`: what it bounds
//! and what it tells of what it dropped.

use super::*;
use crate::error::Refusal;
use crate::test_kit::n;

fn withdrawn(seq: u64) -> Entry {
    Entry::Notice(GetNotice::Withdrawn {
        id: EntryId {
            device: n("/d"),
            seq,
            digest: [seq as u8; 32],
        },
        why: Refusal::NotMember,
    })
}

fn is_entry(taken: Taken) -> bool {
    matches!(taken, Taken::Entry(..))
}

/// Notices weigh nothing, so only a count can bound them, and the count of a queue was kept for
/// after `NOTICE 1`: a holder that sends notices before it, which an honest one never does,
/// could grow the queue without limit.
#[test]
fn notices_before_the_listing_is_read_are_bounded_by_the_count_too() {
    let queue = RemoteQueue::new(2, 1 << 20, 1);
    for _ in 0..3 {
        queue.push(0, Entry::Notice(GetNotice::Lagged { missed: 1 }), 0);
    }
    assert!(is_entry(queue.take()));
    assert!(is_entry(queue.take()));
    let third = queue.take();
    assert!(
        matches!(third, Taken::Behind),
        "a third notice before NOTICE 1 was queued past a count of 2"
    );
}

/// The withdrawals a queue drops are counted, and told once the feed has read what was queued
/// and the stream is reopened: the reopened listing makes the values right, and says nothing of
/// which entries were refused.
#[test]
fn the_withdrawals_a_full_queue_drops_are_counted_and_told() {
    let queue = RemoteQueue::new(2, 1 << 20, 1);
    queue.push(0, Entry::CaughtUp, 0);
    for seq in 0..5 {
        queue.push(0, withdrawn(seq), 0);
    }
    // What was queued: the end of the listing and the first withdrawal.
    assert!(is_entry(queue.take()));
    assert!(is_entry(queue.take()));
    let behind = queue.take();
    assert!(matches!(behind, Taken::Behind), "the queue is behind");
    // A count the holder told of its own drops is counted with these.
    queue.push(
        0,
        Entry::Notice(GetNotice::WithdrawalsMissed { missed: 5 }),
        0,
    );
    let (generation, _) = queue.restart(false, 2);
    match queue.take() {
        Taken::Entry(Entry::Notice(GetNotice::WithdrawalsMissed { missed }), at) => {
            assert_eq!(
                missed,
                4 + 5,
                "the four dropped and the five the holder counted"
            );
            assert_eq!(at, generation);
        }
        _ => panic!("the dropped withdrawals were not told"),
    }
    let after = queue.take();
    assert!(matches!(after, Taken::Empty), "told once");
}

/// A reopening of the `WATCH` for a holder that changed drops what was queued: the withdrawals
/// among it are counted, not forgotten.
#[test]
fn the_withdrawals_a_restart_drops_are_counted() {
    let queue = RemoteQueue::new(8, 1 << 20, 1);
    queue.push(0, Entry::CaughtUp, 0);
    queue.push(0, withdrawn(1), 0);
    queue.push(0, withdrawn(2), 0);
    queue.restart(true, 2);
    assert!(matches!(
        queue.take(),
        Taken::Entry(Entry::Notice(GetNotice::HolderChanged), _)
    ));
    match queue.take() {
        Taken::Entry(Entry::Notice(GetNotice::WithdrawalsMissed { missed }), _) => {
            assert_eq!(missed, 2);
        }
        _ => panic!("the withdrawals the restart dropped were not told"),
    }
}

/// A queue that holds a count of dropped withdrawals is quiet (a feed that goes on from another
/// source does not wait for a reading that cannot happen), and hands the count on once.
#[test]
fn a_queue_owing_the_count_of_dropped_withdrawals_is_quiet_and_hands_it_on_once() {
    let queue = RemoteQueue::new(1, 1 << 20, 1);
    queue.push(0, Entry::CaughtUp, 0);
    queue.push(0, withdrawn(1), 0);
    queue.push(0, withdrawn(2), 0);
    assert!(is_entry(queue.take()));
    assert!(queue.is_quiet(), "nothing is queued");
    // The cap of 1 is held by `CaughtUp` until it is taken, so both withdrawals were dropped.
    assert_eq!(queue.take_owed(), 2, "both dropped withdrawals are owed");
    assert_eq!(queue.take_owed(), 0, "and handed on once");
}

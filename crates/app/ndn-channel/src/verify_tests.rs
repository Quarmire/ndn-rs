use super::*;
use crate::checkpoint::{CheckpointKey, sign};

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// The checkpoint of `[lo, hi)` that lists `entries`, signed by a key of this test.
fn record(lo: u64, hi: u64, entries: &[(u64, u8)]) -> Record {
    let entries: Vec<_> = entries.iter().map(|(s, h)| (*s, [*h; HASH_LEN])).collect();
    let key = CheckpointKey::from_seed(&[7; 32]);
    Record::decode(&sign(&key, 1, 0, lo, hi, &entries).unwrap()).unwrap()
}

/// A frame at `seq0` of `sequences` with the hash `hash`, given.
fn kept(seq0: u64, sequences: u64, hash: u8, at: Instant) -> Kept {
    Kept {
        seq0,
        sequences,
        hash: [hash; HASH_LEN],
        ingress: 1,
        at,
        octets: 100,
        applied: true,
        nth: 0,
        given: true,
        shifts: false,
        control: false,
        replays: None,
    }
}

fn verifier(frames: &[(u64, u64, u8)], at: Instant) -> Verify {
    let mut v = Verify::new(ms(20));
    for (seq0, sequences, hash) in frames {
        v.offer(kept(*seq0, *sequences, *hash, at));
    }
    v
}

fn seqs<'a>(kept: impl IntoIterator<Item = &'a Kept>) -> Vec<u64> {
    kept.into_iter().map(|k| k.seq0).collect()
}

/// A checkpoint settles what it lists, contradicts what it covers and does not list or lists with
/// another hash, leaves unproven what lies below it, and says nothing of what lies above. Nothing
/// is kept of what it judged.
#[test]
fn a_checkpoint_judges_each_frame_once_and_keeps_nothing_of_it() {
    let t0 = Instant::now();
    let mut v = verifier(
        &[(1, 1, 1), (10, 1, 2), (11, 1, 3), (12, 1, 4), (20, 1, 5)],
        t0,
    );
    let judged = v.judge(&record(10, 20, &[(10, 2), (12, 9), (15, 6)]));
    assert_eq!(judged.settled, [10]);
    assert_eq!(seqs(judged.contradicted.iter().map(|(k, _)| k)), [11, 12]);
    assert_eq!(seqs(&judged.unproven), [1]);
    assert_eq!(v.uncovered(), (1, 100), "only 20 is left");
    assert_eq!(v.reached(), 20);
    let again = v.judge(&record(10, 20, &[(10, 2)]));
    assert!(again.settled.is_empty() && again.contradicted.is_empty());
}

/// Frames may be offered out of order; they are judged in the order of their sequences.
#[test]
fn frames_that_came_out_of_order_are_judged_in_order() {
    let t0 = Instant::now();
    let mut v = verifier(&[(5, 1, 5), (2, 1, 2), (9, 1, 9), (3, 1, 3)], t0);
    let judged = v.judge(&record(1, 10, &[(3, 3), (9, 9)]));
    assert_eq!(judged.settled, [3, 9]);
    assert_eq!(seqs(judged.contradicted.iter().map(|(k, _)| k)), [2, 5]);
}

/// Whether the sender sent nothing at a contradicted frame's sequences is only said when the
/// checkpoint shows it: no listed frame begins in them, and the one before them is held and ends
/// below them.
#[test]
fn a_checkpoint_shows_an_empty_place_only_when_no_listed_frame_can_reach_into_it() {
    let t0 = Instant::now();
    let empty = |frames: &[(u64, u64, u8)], listed: &[(u64, u8)]| {
        let mut v = verifier(frames, t0);
        let judged = v.judge(&record(10, 50, listed));
        judged
            .contradicted
            .iter()
            .map(|(k, empty)| (k.seq0, *empty))
            .collect::<Vec<_>>()
    };
    // Nothing was sent before it in the range.
    assert_eq!(empty(&[(12, 1, 1)], &[(20, 2)]), [(12, true)]);
    // A frame of the sender's begins at it, or in it.
    assert_eq!(empty(&[(12, 1, 1)], &[(12, 2)]), [(12, false)]);
    assert_eq!(empty(&[(12, 4, 1)], &[(15, 2)]), [(12, false)]);
    // The frame before it is held and ends below it, or reaches into it.
    assert_eq!(empty(&[(10, 2, 7), (12, 1, 1)], &[(10, 7)]), [(12, true)]);
    assert_eq!(empty(&[(10, 3, 7), (12, 1, 1)], &[(10, 7)]), [(12, false)]);
    // The frame before it never came: nobody says how long it was.
    assert_eq!(empty(&[(12, 1, 1)], &[(10, 7)]), [(12, false)]);
}

/// The clock runs from the oldest frame no checkpoint has judged: held after 100 ms (or four
/// periods), ended at 3 s. A checkpoint that does not cover it does not make it look proven.
#[test]
fn silence_holds_after_100_ms_and_ends_at_3_s() {
    let t0 = Instant::now();
    let mut v = verifier(&[(1, 1, 1)], t0);
    assert_eq!(v.silence(t0 + ms(100)), Silence::Ok);
    assert_eq!(v.silence(t0 + ms(101)), Silence::Hold);
    v.offer(kept(2, 1, 2, t0 + ms(50)));
    v.judge(&record(1, 1, &[]));
    assert_eq!(v.silence(t0 + ms(101)), Silence::Hold, "it covered nothing");
    v.judge(&record(1, 2, &[(1, 1)]));
    assert_eq!(v.silence(t0 + ms(101)), Silence::Ok, "2 waits since 50");
    assert_eq!(v.ends_at(), Some(t0 + ms(3_050)));
    assert_eq!(v.silence(t0 + ms(3_049)), Silence::Hold);
    assert_eq!(v.silence(t0 + ms(3_050)), Silence::End);
    assert!(!v.ended_by_count(t0 + ms(3_050)));
    let mut slow = Verify::new(ms(100));
    slow.offer(kept(1, 1, 1, t0));
    assert_eq!(slow.silence(t0 + ms(400)), Silence::Ok);
    assert_eq!(slow.silence(t0 + ms(401)), Silence::Hold);
}

/// The count ends a session whatever the clock says, and a reader's pause starts the clock again
/// and not the count.
#[test]
fn the_count_holds_at_an_honest_senders_bound_and_ends_at_twice_it() {
    let t0 = Instant::now();
    let mut v = Verify::new(ms(20));
    for seq in 1..=UNCOVERED_FRAMES as u64 {
        v.offer(kept(seq, 1, 1, t0));
    }
    assert_eq!(v.silence(t0), Silence::Ok);
    v.offer(kept(9_000, 1, 1, t0));
    v.restart_clock(t0);
    assert_eq!(v.silence(t0), Silence::Hold);
    for seq in 9_001..9_001 + UNCOVERED_FRAMES as u64 - 1 {
        v.offer(kept(seq, 1, 1, t0));
    }
    assert_eq!(v.silence(t0), Silence::Hold);
    v.offer(kept(20_000, 1, 1, t0));
    assert_eq!(v.silence(t0), Silence::End);
    assert!(v.ended_by_count(t0));
    // The octets by themselves.
    let mut v = Verify::new(ms(20));
    for (seq, octets, want) in [
        (1, UNCOVERED_OCTETS, Silence::Ok),
        (2, 1, Silence::Hold),
        (3, UNCOVERED_OCTETS - 1, Silence::Hold),
        (4, 1, Silence::End),
    ] {
        v.offer(Kept {
            octets,
            ..kept(seq, 1, 1, t0)
        });
        assert_eq!(v.silence(t0), want, "{seq}");
    }
}

/// A reader that paused did not read the sender's checkpoints: what waits for one starts its wait
/// again. With nothing waiting there is no clock to start.
#[test]
fn a_pause_starts_the_wait_again() {
    let t0 = Instant::now();
    let mut v = verifier(&[(1, 1, 1)], t0);
    v.restart_clock(t0 + ms(2_900));
    assert_eq!(v.silence(t0 + ms(3_000)), Silence::Ok);
    v.judge(&record(1, 2, &[(1, 1)]));
    v.restart_clock(t0 + ms(3_000));
    assert_eq!(v.ends_at(), None);
}

/// Two checkpoints a period, a burst of 64, and what an honest sender earns by what it sends.
#[test]
fn the_bucket_of_a_channel_lets_an_honest_sender_through() {
    let t0 = Instant::now();
    let mut b = Bucket::for_period(ms(20));
    for _ in 0..CHECKPOINT_BURST as usize {
        assert!(b.take(t0));
    }
    assert!(!b.take(t0));
    assert!(b.take(t0 + ms(10)), "100 a second");
    assert!(!b.take(t0 + ms(10)));
    b.credit(CHECKPOINT_OCTETS);
    assert!(b.take(t0 + ms(10)), "512 KiB earn one");
    for _ in 0..CHECKPOINT_FRAMES {
        b.credit(1);
    }
    assert!((b.tokens() - 1.0).abs() < 0.01, "1,024 frames earn one");
    // A slow sender's bucket still fills four times a second.
    let mut slow = Bucket::for_period(ms(2_000));
    while slow.take(t0) {}
    assert!(slow.take(t0 + ms(250)));
}

/// Greedy channels take all the verifications of the process: each other channel still has an equal
/// part, a second and at once.
#[test]
fn no_channel_can_use_up_the_verifications_of_the_others() {
    let t0 = Instant::now();
    let ceiling = Ceiling::default();
    let mut greedy = Bucket::fair();
    let mut honest = Bucket::fair();
    let mut taken = 0;
    for ms_ in 0..2_000 {
        let now = t0 + ms(ms_);
        while ceiling.take(now, &mut greedy, 50) {
            taken += 1;
        }
        if ms_ % 20 == 0 {
            assert!(ceiling.take(now, &mut honest, 50), "at {ms_} ms");
        }
    }
    // The ceiling, its burst, and at most as much again for the parts.
    assert!((8_000..8_600).contains(&taken), "{taken}");
}

/// Every channel that holds frames may hold an equal part of the process's 16 MiB, at most 4 MiB;
/// what a share held is given back with it.
#[test]
fn held_frames_are_shared_equally_between_the_channels_that_hold_some() {
    let budget = Arc::new(Budget::default());
    let a = budget.share();
    assert_eq!(a.try_charge(HOLD_BYTES), Charge::Granted);
    assert_eq!(a.try_charge(1), Charge::OverShare);
    let others: Vec<_> = (0..7).map(|_| budget.share()).collect();
    assert_eq!(a.over(), HOLD_BYTES - NODE_BYTES / 8, "its part is 2 MiB");
    for share in &others[..6] {
        assert_eq!(share.try_charge(NODE_BYTES / 8), Charge::Granted);
        assert_eq!(share.try_charge(1), Charge::OverShare);
    }
    assert_eq!(others[6].try_charge(1), Charge::Starved, "a holds too much");
    a.release(a.over());
    assert_eq!(others[6].try_charge(NODE_BYTES / 8), Charge::Granted);
    assert_eq!(budget.used(), NODE_BYTES);
    drop(others);
    assert_eq!(budget.used(), NODE_BYTES / 8);
    drop(a);
    assert_eq!(budget.used(), 0);
}

//! The sender's channel table: when the key changes, caps, the asker's bucket, what runs out. Time
//! is an `Instant` the case moves by hand: no case reads a clock.

use std::sync::atomic::AtomicU64;

use super::*;
use crate::kit::{policy_of, signer};

const LATEST: ChannelMode = ChannelMode::Latest;
const HOUR: Duration = Duration::from_secs(3_600);
const LONG: Duration = Duration::from_secs(1 << 30);

/// A table, the epoch of its collections, and the start of its time.
struct Rig {
    table: Channels,
    epoch: Arc<AtomicU64>,
    task: Arc<Notify>,
    t0: Instant,
}

impl Rig {
    fn new() -> Rig {
        Rig {
            table: Channels::default(),
            epoch: Arc::default(),
            task: Arc::default(),
            t0: Instant::now(),
        }
    }

    fn at(&self, secs: u64) -> Instant {
        self.t0 + Duration::from_secs(secs)
    }

    fn opening(&self, judged: u64) -> Opening {
        let epoch = Arc::clone(&self.epoch);
        Opening {
            epoch: Arc::new(move || epoch.load(Ordering::SeqCst)),
            task: Arc::clone(&self.task),
            judged,
            until: self.t0 + LONG,
            sender: "/alice/laptop/32=chan/i1".parse().unwrap(),
        }
    }

    /// `signer`, judged at the epoch now, asks for `secs`.
    fn admit(&self, signer: &Signer, secs: u64, now: Instant) -> Result<Admitted, NotAdmitted> {
        self.admit_in(&policy_of("/notes"), signer, secs, now)
    }

    fn admit_in(
        &self,
        policy: &PolicyId,
        signer: &Signer,
        secs: u64,
        now: Instant,
    ) -> Result<Admitted, NotAdmitted> {
        let asker = Asker {
            signer,
            until: self.t0 + LONG,
            wanted: Duration::from_secs(secs),
            new: false,
        };
        let epoch = self.epoch.load(Ordering::SeqCst);
        self.table.open(policy, LATEST, self.opening(epoch), now)?;
        self.table.admit(policy, LATEST, &asker, epoch, now)
    }

    /// The channel is judged at the epoch now; `gone` may no longer listen.
    fn judge(&self, gone: &[&Signer], now: Instant) -> Vec<ChannelMode> {
        let epoch = self.epoch.load(Ordering::SeqCst);
        let until = self.t0 + LONG;
        self.table
            .judged(&policy_of("/notes"), epoch, until, now, |s| {
                (!gone.contains(&s)).then_some(until)
            })
    }

    fn key_epoch(&self) -> u32 {
        let key = self.table.current(&policy_of("/notes"), LATEST).unwrap();
        assert_eq!(key.live.key_epoch.load(Ordering::SeqCst), key.key_epoch);
        key.key_epoch
    }

    fn receivers(&self) -> Vec<Name> {
        self.table.receivers(&policy_of("/notes"), LATEST)
    }
}

/// Bob's phone renewed under a new key of its own, and then the certificate of its old one ends: the
/// channel changes its key, and the phone is still a listener that must hear of it.
#[test]
fn a_device_whose_old_key_ended_is_still_a_listener() {
    let rig = Rig::new();
    let old = signer("/bob", "phone");
    let new = Signer {
        key: "/bob/phone/KEY/2".parse().unwrap(),
        key_digest: [2; 32],
        ..old.clone()
    };
    rig.admit(&old, 3_600, rig.t0).unwrap();
    rig.admit(&new, 3_600, rig.at(10)).unwrap();
    assert_eq!(rig.judge(&[&old], rig.at(20)), [LATEST]);
    assert_eq!(rig.receivers(), std::slice::from_ref(&new.device));
    assert_eq!(rig.judge(&[&new], rig.at(30)), Vec::<ChannelMode>::new());
}

/// An ask that says it holds no session is a claim when the device is listed, which the sender's
/// limiter judges; only a device that was never listed is new.
#[test]
fn a_listed_device_that_says_it_is_new_makes_a_claim() {
    let rig = Rig::new();
    let (bob, carol) = (signer("/bob", "phone"), signer("/carol", "tablet"));
    let ask = |who: &Signer, new, at| {
        let asker = Asker {
            signer: who,
            until: rig.t0 + LONG,
            wanted: HOUR,
            new,
        };
        let given = rig.table.admit(&policy_of("/notes"), LATEST, &asker, 0, at);
        let given = given.unwrap();
        (given.fresh, given.claim)
    };
    let opening = rig.opening(0);
    let policy = policy_of("/notes");
    rig.table.open(&policy, LATEST, opening, rig.t0).unwrap();
    assert_eq!(ask(&bob, true, rig.t0), (true, false));
    assert_eq!(ask(&bob, false, rig.at(1)), (false, false), "a renewal");
    assert_eq!(ask(&bob, true, rig.at(2)), (false, true));
    assert_eq!(ask(&carol, false, rig.at(3)), (true, false));
}

/// A renewal, a listener that left without a word and a lease that ran out change no key. A
/// removal does, at once, also of somebody whose lease had ended long before.
#[test]
fn only_a_holder_that_may_no_longer_listen_changes_the_key() {
    let rig = Rig::new();
    let (bob, carol) = (signer("/bob", "phone"), signer("/carol", "tablet"));
    let first = rig.admit(&bob, 3_600, rig.t0).unwrap();
    let hers = rig.admit(&carol, 60, rig.t0).unwrap();
    assert_eq!(
        first.key.expose(),
        hers.key.expose(),
        "one key for everyone"
    );
    assert_eq!(first.send.id, hers.send.id);
    // Bob renews again and again, with the same key.
    for secs in [10, 45, 1_800, 2_700] {
        let again = rig.admit(&bob, 3_600, rig.at(secs)).unwrap();
        assert_eq!(again.key.expose(), first.key.expose());
        assert!(!again.fresh);
    }
    // Carol's lease of a minute ran out: she is no receiver, and the key stays.
    rig.table.expire(rig.at(64));
    assert_eq!(rig.receivers().len(), 2, "inside the grace");
    rig.table.expire(rig.at(66));
    assert_eq!(rig.receivers(), std::slice::from_ref(&bob.device));
    assert_eq!(rig.key_epoch(), 0);
    // Nobody lost a right: nothing changes.
    assert!(rig.judge(&[], rig.at(70)).is_empty());
    assert_eq!(rig.key_epoch(), 0);
    // Carol, whose lease ended, is removed: she still holds the key, so it changes.
    assert_eq!(rig.judge(&[&carol], rig.at(3_000)), [LATEST]);
    assert_eq!(rig.key_epoch(), 1);
    let again = rig.admit(&bob, 3_600, rig.at(3_001)).unwrap();
    assert_ne!(again.key.expose(), first.key.expose());
    // She was never given the new one: her removal changes it no more.
    assert!(rig.judge(&[&carol], rig.at(3_002)).is_empty());
    // A receiver that is removed is dropped with the change.
    assert_eq!(rig.judge(&[&bob], rig.at(3_003)), [LATEST]);
    assert_eq!((rig.key_epoch(), rig.receivers().len()), (2, 0));
}

/// The channel remembers 1,024 holders of a key. It changes the key before it gives it to one more,
/// and starts over with that one.
#[test]
fn the_1025th_holder_changes_the_key_first() {
    let rig = Rig::new();
    // Eight to a person, each letting go before the next ones come, so no other cap is met.
    let signers: Vec<Signer> = (0..=HOLDERS_MAX)
        .map(|i| signer(&format!("/p{}", i / 8), &format!("d{i}")))
        .collect();
    for (i, s) in signers.iter().enumerate() {
        let now = rig.at(66 * (i as u64 / 128));
        rig.table.expire(now);
        let given = rig.admit(s, 60, now).unwrap();
        let epoch = u32::from(i == HOLDERS_MAX);
        assert_eq!(given.send.key_epoch, epoch, "holder {}", i + 1);
    }
    assert_eq!(rig.table.holder_count(&policy_of("/notes"), LATEST), 1);
    // One of the first holds the old key: his removal changes nothing any more.
    assert!(rig.judge(&[&signers[0]], rig.at(600)).is_empty());
    // The one with the new key is remembered.
    assert_eq!(rig.judge(&[&signers[HOLDERS_MAX]], rig.at(600)), [LATEST]);
    // A holder that asks again is no other holder.
    let rig = Rig::new();
    for i in 0..HOLDERS_MAX as u64 + 5 {
        rig.admit(&signers[0], 60, rig.at(i)).unwrap();
    }
    assert_eq!(rig.key_epoch(), 0);
}

/// An asker is given the key only while what he was judged at, what the channel was judged at and
/// the present are one: otherwise he is judged again, the task is told, and nothing is entered.
#[test]
fn an_asker_judged_at_another_epoch_than_the_channel_or_the_present_is_judged_again() {
    let rig = Rig::new();
    let (bob, carol) = (signer("/bob", "phone"), signer("/carol", "tablet"));
    rig.admit(&bob, 60, rig.t0).unwrap();
    let asker = Asker {
        signer: &carol,
        until: rig.t0 + LONG,
        wanted: HOUR,
        new: false,
    };
    let asked = |judged| {
        let given = rig
            .table
            .admit(&policy_of("/notes"), LATEST, &asker, judged, rig.t0);
        given.err()
    };
    // It moved: he was judged before it (0), or after it with the channel not yet judged (1).
    rig.epoch.store(1, Ordering::SeqCst);
    assert_eq!(asked(0), Some(NotAdmitted::Moved));
    assert_eq!(asked(1), Some(NotAdmitted::Moved));
    assert_eq!(rig.receivers(), std::slice::from_ref(&bob.device));
    // The holders were judged meanwhile, without him: he comes too late.
    rig.judge(&[], rig.t0);
    assert_eq!(asked(0), Some(NotAdmitted::Moved));
    assert_eq!(rig.table.holder_count(&policy_of("/notes"), LATEST), 1);
    assert_eq!(asked(1), None);
    // Nobody's right is known: nobody is given a key.
    let why = crate::refusal::undecided("a list is missing");
    rig.table.undecided(&policy_of("/notes"), 1, &why);
    assert_eq!(asked(1), Some(NotAdmitted::Moved));
}

/// What was judged holds until the collection moves, and nobody's right is known until it is judged
/// again: the frame layer is told which.
#[test]
fn a_channel_says_whether_its_judgement_holds() {
    let rig = Rig::new();
    let policy = policy_of("/notes");
    let key = rig.table.open(&policy, LATEST, rig.opening(0), rig.t0);
    let live = key.unwrap().live;
    let judged = |live: &LiveState| matches!(live.standing(), Standing::Judged);
    assert!(judged(&live) && rig.table.to_judge(rig.t0).is_empty());
    rig.epoch.store(1, Ordering::SeqCst);
    assert!(matches!(live.standing(), Standing::Moved));
    assert_eq!(rig.table.to_judge(rig.t0), std::slice::from_ref(&policy));
    let why = crate::refusal::undecided("a list is missing");
    rig.table.undecided(&policy, 1, &why);
    assert!(matches!(live.standing(), Standing::Undecided(w) if w == why));
    assert_eq!(rig.table.to_judge(rig.t0), std::slice::from_ref(&policy));
    rig.judge(&[], rig.t0);
    assert!(judged(&live) && rig.table.to_judge(rig.t0).is_empty());
    // A judgement of an epoch that has passed does not hold.
    rig.epoch.store(3, Ordering::SeqCst);
    let until = rig.t0 + LONG;
    rig.table.judged(&policy, 2, until, rig.t0, |_| None);
    assert!(matches!(live.standing(), Standing::Moved));
    // A right that ended is judged again though nothing moved.
    let ends = rig.at(10);
    rig.table.judged(&policy, 3, ends, rig.t0, |_| None);
    assert!(rig.table.to_judge(rig.at(9)).is_empty());
    assert_eq!(rig.table.to_judge(ends), std::slice::from_ref(&policy));
    assert_eq!(rig.table.expire(rig.t0), Some(ends));
}

/// A lease is what was asked for between a minute and an hour, and never past the end of the key
/// that asked.
#[test]
fn a_lease_is_at_most_an_hour_and_never_past_the_end_of_the_askers_key() {
    let rig = Rig::new();
    let bob = signer("/bob", "phone");
    for (wanted, given) in [(1, 60), (60, 60), (90, 90), (3_600, 3_600), (86_400, 3_600)] {
        let lease = rig.admit(&bob, wanted, rig.t0).unwrap().lifetime;
        assert_eq!(lease, Duration::from_secs(given), "asked for {wanted}");
    }
    let asker = Asker {
        signer: &bob,
        until: rig.at(600),
        wanted: HOUR,
        new: false,
    };
    let given = rig
        .table
        .admit(&policy_of("/notes"), LATEST, &asker, 0, rig.t0)
        .unwrap();
    assert_eq!(given.lifetime, Duration::from_secs(600));
}

#[test]
fn a_process_keeps_64_channels_a_channel_256_receivers_and_a_person_32_of_them() {
    let rig = Rig::new();
    let bob = signer("/bob", "phone");
    for i in 0..CHANNELS_PER_SENDER {
        rig.admit_in(&policy_of(&format!("/c{i}")), &bob, 60, rig.t0)
            .unwrap();
    }
    let over = policy_of("/over");
    let refused = rig.admit_in(&over, &bob, 60, rig.t0).err();
    assert_eq!(refused, Some(NotAdmitted::Channels));
    let opened = rig.table.open(&over, LATEST, rig.opening(0), rig.t0).err();
    assert_eq!(opened, Some(NotAdmitted::Channels));
    // One it has takes more receivers: 32 of one person, 256 in all.
    let held = policy_of("/c0");
    let admit = |person: &str, i: usize| {
        let s = signer(person, &format!("d{i}"));
        rig.admit_in(&held, &s, 60, rig.t0).err()
    };
    for i in 1..RECEIVERS_PER_PERSON {
        assert_eq!(admit("/bob", i), None);
    }
    assert_eq!(admit("/bob", 99), Some(NotAdmitted::Person));
    for i in 0..RECEIVERS_PER_CHANNEL - RECEIVERS_PER_PERSON {
        assert_eq!(admit(&format!("/p{}", i / 32), i), None);
    }
    assert_eq!(admit("/carol", 0), Some(NotAdmitted::Receivers));
    // A receiver it has is renewed all the same.
    assert!(rig.admit_in(&held, &bob, 60, rig.t0).is_ok());
}

/// 4 asks a second, 8 at once, for each key by itself; what an ask that is not verified names costs
/// nobody anything.
#[test]
fn a_key_asks_8_times_at_once_and_4_times_a_second() {
    let rig = Rig::new();
    let (bob, carol) = (signer("/bob", "phone").key, signer("/carol", "tablet").key);
    for _ in 0..8 {
        assert!(!rig.table.over_rate(&bob, rig.t0));
        assert!(rig.table.throttle(&bob, rig.t0));
    }
    assert!(rig.table.over_rate(&bob, rig.t0));
    assert!(!rig.table.throttle(&bob, rig.t0));
    assert!(rig.table.throttle(&carol, rig.t0));
    let soon = rig.t0 + Duration::from_millis(250);
    assert!(!rig.table.over_rate(&bob, soon));
    assert!(rig.table.throttle(&bob, soon));
    assert!(!rig.table.throttle(&bob, soon));
}

/// A channel is announced when it is made and every 30 s, with every mode of its collection.
#[test]
fn a_channel_is_announced_at_once_and_every_30_s() {
    let rig = Rig::new();
    let policy = policy_of("/notes");
    let open = |mode| {
        rig.table
            .open(&policy, mode, rig.opening(0), rig.t0)
            .unwrap();
    };
    assert!(rig.table.announce_due(rig.t0).is_empty());
    open(LATEST);
    assert_eq!(
        rig.table.announce_due(rig.t0),
        std::slice::from_ref(&policy)
    );
    assert!(rig.table.announce_due(rig.at(29)).is_empty());
    open(ChannelMode::Reliable);
    assert_eq!(
        rig.table.announce_due(rig.at(29)),
        std::slice::from_ref(&policy)
    );
    assert_eq!(rig.table.modes(&policy), [LATEST, ChannelMode::Reliable]);
    assert!(rig.table.announce_due(rig.at(58)).is_empty());
    assert_eq!(rig.table.announce_due(rig.at(59)), [policy]);
}

/// A channel nobody receives is kept for an hour. One that is closed is over when its `END` is
/// sealed, and once the channels are closed none is made.
#[test]
fn a_channel_ends_after_an_hour_of_nobody_or_when_it_is_closed() {
    let rig = Rig::new();
    let policy = policy_of("/notes");
    let bob = signer("/bob", "phone");
    rig.admit(&bob, 60, rig.t0).unwrap();
    assert_eq!(rig.table.expire(rig.at(65)), Some(rig.at(65 + 3_600)));
    rig.table.expire(rig.at(3_664));
    assert_eq!(rig.table.count(), 1);
    assert_eq!(rig.table.expire(rig.at(3_665)), None);
    assert_eq!(rig.table.count(), 0);

    let key = rig.table.open(&policy, LATEST, rig.opening(0), rig.t0);
    let key = key.unwrap();
    let ended = rig.table.close(&policy, LATEST).unwrap();
    assert!(
        !key.live.closed.load(Ordering::SeqCst),
        "END is sealed first"
    );
    assert_eq!(ended.key().id, key.id);
    drop(ended);
    assert!(key.live.closed.load(Ordering::SeqCst));
    assert!(rig.table.close(&policy, LATEST).is_none());
    // Another one is another channel.
    let next = rig.table.open(&policy, LATEST, rig.opening(0), rig.t0);
    assert_ne!(next.unwrap().id, key.id);
    assert_eq!(rig.table.close_all().len(), 1);
    let refused = rig.admit(&bob, 60, rig.t0).err();
    assert_eq!(refused, Some(NotAdmitted::Closed));
}

//! What a device holds of a sender's channel: how long, under which key, and which session gives
//! way to which. Time is an `Instant` the case moves by hand.

use super::*;
use crate::kit::{Forge, policy, signer};

const DATAGRAM: SideClass = SideClass::Datagram;
const STREAM: SideClass = SideClass::Stream;

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn answer(ch: &Forge, lifetime: u64) -> Answered {
    Answered {
        record: ch.record(1, lifetime),
        policy: policy(),
        key: ChannelKey::from_bytes(*ch.key.expose()),
        signer: ch.who.clone(),
        until: Instant::now() + secs(1 << 24),
        epoch: Arc::new(|| 0),
        judged: 0,
    }
}

fn laptop(mode: ChannelMode) -> Forge {
    Forge::new(mode, &signer("/alice", "laptop"))
}

/// What a frame of `class` under the key epoch `low` meets, in a word.
fn key(s: &RecvSession, low: u8, class: SideClass, now: Instant) -> &'static str {
    match s.key_for(low, class, now) {
        KeyFor::Held { epoch, .. } => {
            assert_eq!(epoch as u8, low);
            "held"
        }
        KeyFor::Newer => "newer",
        KeyFor::Over => "over",
        KeyFor::Ended => "ended",
    }
}

/// A frame of `class` under `low` came and opened.
fn opens(s: &RecvSession, low: u8, class: SideClass, now: Instant) {
    match s.key_for(low, class, now) {
        KeyFor::Held { epoch, closes, .. } => s.opened(epoch, class, closes, now),
        _ => panic!("no key for it"),
    }
}

#[test]
fn a_session_is_used_for_its_lifetime_and_5_s_more() {
    let t0 = Instant::now();
    let ch = laptop(ChannelMode::Latest);
    let s = RecvSession::new(answer(&ch, 10), t0).unwrap();
    let last = t0 + Duration::from_millis(14_999);
    assert!(s.usable(last));
    assert_eq!(key(&s, 0, DATAGRAM, last), "held");
    assert!(!s.usable(t0 + secs(15)));
    assert_eq!(key(&s, 0, DATAGRAM, t0 + secs(15)), "ended");
    // A renewal counts from its own receipt.
    s.renewed(answer(&ch, 10), t0 + secs(8)).unwrap();
    assert_eq!(s.lapses_at(), t0 + secs(23));
}

/// A renewal is due at three quarters of the lifetime, counted anew by the answer it brings, and
/// again after 10 s when it brings none.
#[test]
fn a_renewal_is_due_at_three_quarters() {
    let t0 = Instant::now();
    let ch = laptop(ChannelMode::Latest);
    let s = RecvSession::new(answer(&ch, 100), t0).unwrap();
    assert_eq!(s.renew_at(), t0 + secs(75));
    s.renew_by(t0 + secs(85));
    assert_eq!(s.renew_at(), t0 + secs(85));
    s.renewed(answer(&ch, 100), t0 + secs(85)).unwrap();
    assert_eq!(s.renew_at(), t0 + secs(160));
}

/// Two answers for one channel are installed at the same moment: the second finds the first, and
/// renews it.
#[test]
fn a_channel_that_is_held_is_not_put_beside_itself() {
    let store = RecvSessions::default();
    let ch = laptop(ChannelMode::Latest);
    let of = || Arc::new(RecvSession::new(answer(&ch, 10), Instant::now()).unwrap());
    let first = of();
    assert!(
        store
            .insert(Arc::clone(&first), &ch.who.device)
            .unwrap()
            .is_empty()
    );
    match store.insert(of(), &ch.who.device) {
        Err(Taken::Held(held)) => assert!(Arc::ptr_eq(&held, &first)),
        other => panic!("{other:?}"),
    }
    assert_eq!(store.all().len(), 1);
}

/// Two keys are held for 5 s after the answer that brought the new one. A frame under a key that is
/// not held says nothing: neither when the sender changed it, nor how long the old one is good.
#[test]
fn the_old_key_is_over_5_s_after_the_answer_whatever_came_before_it() {
    let t0 = Instant::now();
    let mut ch = laptop(ChannelMode::Latest);
    let s = RecvSession::new(answer(&ch, 3_600), t0).unwrap();
    let old = ch.key.frame_key(ch.id, 0);
    assert_eq!(key(&s, 1, DATAGRAM, t0 + secs(100)), "newer");
    assert_eq!(key(&s, 255, DATAGRAM, t0 + secs(100)), "over");
    ch.rekey();
    let t1 = t0 + secs(200);
    s.renewed(answer(&ch, 3_600), t1).unwrap();
    let last = t1 + Duration::from_millis(4_999);
    for class in [DATAGRAM, STREAM] {
        assert_eq!(
            (key(&s, 0, class, last), key(&s, 1, class, last)),
            ("held", "held")
        );
        let KeyFor::Held { key: held, .. } = s.key_for(0, class, last) else {
            panic!("no old key")
        };
        assert_eq!(held.expose(), old.expose());
        assert_eq!(key(&s, 0, class, t1 + secs(5)), "over");
        assert_eq!(key(&s, 1, class, t1 + secs(5)), "held");
    }
    // The same epoch again with other octets changes the lifetime and not the key.
    let mut same = answer(&ch, 60);
    same.key = ChannelKey::random();
    s.renewed(same, t1 + secs(6)).unwrap();
    let KeyFor::Held { key: held, .. } = s.key_for(1, STREAM, t1 + secs(6)) else {
        panic!("no key")
    };
    assert_eq!(held.expose(), ch.key.frame_key(ch.id, 1).expose());
    assert_eq!(s.key_epoch(), 1);
}

/// The first frame that opens under the new key closes the old one, for its lane: one of the stream
/// for both, a datagram for datagrams.
#[test]
fn a_frame_under_the_new_key_closes_the_old_one_for_its_lane() {
    let t0 = Instant::now();
    let renewed = || {
        let mut ch = laptop(ChannelMode::Latest);
        let s = RecvSession::new(answer(&ch, 3_600), t0).unwrap();
        ch.rekey();
        s.renewed(answer(&ch, 3_600), t0).unwrap();
        s
    };
    let s = renewed();
    // The old key's own frames close nothing.
    opens(&s, 0, DATAGRAM, t0);
    opens(&s, 0, STREAM, t0);
    assert_eq!(key(&s, 0, DATAGRAM, t0), "held");
    opens(&s, 1, DATAGRAM, t0);
    assert_eq!(key(&s, 0, DATAGRAM, t0), "over");
    assert_eq!(
        key(&s, 0, STREAM, t0),
        "held",
        "the last checkpoint may follow"
    );
    opens(&s, 1, STREAM, t0);
    assert_eq!(key(&s, 0, STREAM, t0), "over");

    let s = renewed();
    opens(&s, 1, STREAM, t0);
    assert_eq!(
        (key(&s, 0, DATAGRAM, t0), key(&s, 0, STREAM, t0)),
        ("over", "over")
    );
}

/// A sender is asked again at most once a second because of frames, whatever its channels.
#[test]
fn a_sender_is_asked_once_a_second() {
    let t0 = Instant::now();
    let store = RecvSessions::default();
    let session = |ch: &Forge| Arc::new(RecvSession::new(answer(ch, 60), t0).unwrap());
    let (latest, reliable) = (
        session(&laptop(ChannelMode::Latest)),
        session(&laptop(ChannelMode::Reliable)),
    );
    let other = session(&Forge::new(ChannelMode::Latest, &signer("/bob", "phone")));
    let ms = |n| t0 + Duration::from_millis(n);
    let may = |s: &RecvSession, at| store.may_ask(s, at, false) == at;
    assert!(may(&latest, t0));
    assert!(!may(&latest, ms(999)));
    assert!(!may(&reliable, ms(999)));
    assert!(may(&other, t0));
    assert!(may(&reliable, ms(1_000)));
    assert!(!may(&latest, ms(1_001)));
    // One that is owed has the next place, and another that is owed shares it.
    assert_eq!(store.may_ask(&latest, ms(1_100), true), ms(2_000));
    assert_eq!(store.may_ask(&latest, ms(1_200), true), ms(2_000));
    assert!(!may(&latest, ms(2_500)));
    assert!(may(&latest, ms(3_000)));
}

/// A program that begins a new channel ends its old one; the channel of another program, mode or
/// collection stays. An id that somebody else's channel has is refused and changes nothing.
#[test]
fn a_new_channel_of_a_program_replaces_its_old_one_and_no_other() {
    let t0 = Instant::now();
    let store = RecvSessions::default();
    let put = |ch: &Forge| {
        let session = Arc::new(RecvSession::new(answer(ch, 60), t0).unwrap());
        match store.insert(session, &ch.who.device) {
            Ok(left) => Ok(left.iter().map(|s| s.id()).collect::<Vec<_>>()),
            Err(Taken::By(sender)) => Err(sender),
            Err(Taken::Held(_)) => panic!("it is held already"),
        }
    };
    let first = laptop(ChannelMode::Latest);
    assert_eq!(put(&first), Ok(vec![]));
    assert_eq!(put(&laptop(ChannelMode::Reliable)), Ok(vec![]));
    let mut other = laptop(ChannelMode::Latest);
    other.inst = "i2";
    assert_eq!(put(&other), Ok(vec![]));
    let generation = store.generation();
    let second = laptop(ChannelMode::Latest);
    assert_eq!(put(&second), Ok(vec![first.id]));
    assert!(store.get(first.id).is_none());
    assert_ne!(store.generation(), generation);
    // Bob's session names Alice's id.
    let mut bobs = Forge::new(ChannelMode::Latest, &signer("/bob", "phone"));
    bobs.id = second.id;
    assert_eq!(put(&bobs), Err(second.sender()));
    assert_eq!(store.get(second.id).unwrap().sender(), &second.sender());
}

/// The ninth program of a device takes the place of the one heard from longest ago; other devices
/// have eight of their own.
#[test]
fn of_nine_programs_of_a_device_the_one_heard_from_longest_ago_gives_way() {
    let t0 = Instant::now();
    let store = RecvSessions::default();
    const NAMES: [&str; 9] = ["i1", "i2", "i3", "i4", "i5", "i6", "i7", "i8", "i9"];
    let mut held: Vec<Arc<RecvSession>> = Vec::new();
    for inst in NAMES {
        let mut ch = laptop(ChannelMode::Latest);
        ch.inst = inst;
        let session = Arc::new(RecvSession::new(answer(&ch, 3_600), t0).unwrap());
        if inst == "i9" {
            // All but the third were heard since.
            for (at, s) in held.iter().enumerate().filter(|(at, _)| *at != 2) {
                opens(s, 0, STREAM, t0 + secs(1 + at as u64));
            }
        }
        let left = store.insert(Arc::clone(&session), &ch.who.device).unwrap();
        let left: Vec<_> = left.iter().map(|s| s.id()).collect();
        let third = held.get(2).map(|s| s.id());
        assert_eq!(
            left,
            third
                .filter(|_| inst == "i9")
                .into_iter()
                .collect::<Vec<_>>()
        );
        held.push(session);
    }
    assert_eq!(store.all().len(), PER_DEVICE_MAX);
    let phone = Forge::new(ChannelMode::Latest, &signer("/alice", "phone"));
    let session = Arc::new(RecvSession::new(answer(&phone, 60), t0).unwrap());
    assert!(store.insert(session, &phone.who.device).unwrap().is_empty());
}

/// One person's devices have sixteen programs heard between them in a collection and mode, and
/// others have theirs.
#[test]
fn one_persons_devices_share_sixteen_programs() {
    let t0 = Instant::now();
    let store = RecvSessions::default();
    let mut first = None;
    for (n, device) in ["d1", "d2", "d3"].iter().enumerate() {
        for (m, inst) in ["i1", "i2", "i3", "i4", "i5", "i6"].iter().enumerate() {
            let mut ch = Forge::new(ChannelMode::Latest, &signer("/alice", device));
            ch.inst = inst;
            let at = t0 + secs((n * 6 + m) as u64);
            let session = Arc::new(RecvSession::new(answer(&ch, 3_600), at).unwrap());
            first.get_or_insert(session.id());
            let left = store.insert(session, &ch.who.device).unwrap();
            let left: Vec<_> = left.iter().map(|s| s.id()).collect();
            assert_eq!(left.len(), usize::from(n * 6 + m >= 16), "{device} {inst}");
            if n * 6 + m == 16 {
                assert_eq!(left, [first.unwrap()], "heard from longest ago");
            }
        }
    }
    let bob = Forge::new(ChannelMode::Latest, &signer("/bob", "phone"));
    let session = Arc::new(RecvSession::new(answer(&bob, 60), t0).unwrap());
    assert!(store.insert(session, &bob.who.device).unwrap().is_empty());
}

/// A renewal keeps the checkpoint key: another one is refused and changes nothing. A session whose
/// checkpoint key is no key is refused.
#[test]
fn a_channel_has_one_checkpoint_key_for_its_whole_life() {
    let t0 = Instant::now();
    let mut ch = laptop(ChannelMode::Latest);
    let s = RecvSession::new(answer(&ch, 10), t0).unwrap();
    ch.rekey();
    let mut other = answer(&ch, 3_600);
    other.record.ckpt_key = laptop(ChannelMode::Latest).ckpt.public();
    let refused = s.renewed(other, t0 + secs(1)).unwrap_err();
    assert!(refused.why.contains("checkpoint key"), "{refused:?}");
    assert_eq!((s.key_epoch(), s.lapses_at()), (0, t0 + secs(15)));
    s.renewed(answer(&ch, 10), t0 + secs(1)).unwrap();
    assert_eq!(s.key_epoch(), 1);

    let no_point = (0..=255u8)
        .map(|n| [n; 32])
        .find(|octets| Ed25519PublicKey::from_bytes(octets).is_none());
    let mut bad = answer(&ch, 10);
    bad.record.ckpt_key = no_point.expect("32 octets that are no point");
    let refused = RecvSession::new(bad, t0).unwrap_err();
    assert!(refused.why.contains("checkpoint key"), "{refused:?}");
}

/// What was judged of a sender holds until its collection moves.
#[test]
fn a_session_says_whether_its_sender_was_judged_since_the_collection_moved() {
    let t0 = Instant::now();
    let epoch = Arc::new(AtomicU64::new(4));
    let at = Arc::clone(&epoch);
    let ch = laptop(ChannelMode::Latest);
    let mut given = answer(&ch, 60);
    given.epoch = Arc::new(move || at.load(Ordering::SeqCst));
    given.judged = 4;
    let s = RecvSession::new(given, t0).unwrap();
    assert!(s.is_current() && !s.is_undecided());
    epoch.store(5, Ordering::SeqCst);
    assert!(!s.is_current());
    s.pause(5);
    assert!(s.is_current() && s.is_undecided());
    s.decided(5);
    assert!(s.is_current() && !s.is_undecided());
}

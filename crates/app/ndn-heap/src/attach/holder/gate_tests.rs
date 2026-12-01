//! The pull gate's wake-up: a stream that was refused a permit because another stream held it
//! for a poll that found nothing is woken when that permit is given back. It never reached its
//! own `Items`, so no source of items holds its waker: the gate is the only thing that can wake
//! it, and a gate that woke only for a permit that held an item left such a stream asleep until
//! some other item went by (a `get` whose listing never arrived, `ndn-heap` equivalence suite).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};

use super::gate::{PullGate, pull};
use super::stats::Counters;

struct Woken(AtomicUsize);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }
}

fn waker() -> (Arc<Woken>, Waker) {
    let woken = Arc::new(Woken(AtomicUsize::new(0)));
    (Arc::clone(&woken), Waker::from(woken))
}

/// Stream `a` polls its source holding a permit of `a_gates`; while it does, stream `b` asks for
/// one of `b_gates` and is refused (the two share a gate with one permit). `a`'s poll finds
/// nothing. Returns how many times `b` was woken afterwards.
fn woken_after_a_poll_that_found_nothing(
    a_gates: (&Arc<PullGate>, &Arc<PullGate>),
    b_gates: (&Arc<PullGate>, &Arc<PullGate>),
) -> usize {
    let counters = Arc::new(Counters::default());
    let (b_woken, b_waker) = waker();
    let mut a = Box::pin(pull::<()>(a_gates.0, a_gates.1, &counters, |_| {
        let mut b = Box::pin(pull::<()>(b_gates.0, b_gates.1, &counters, |_| {
            panic!("b was given a permit while a held the only one")
        }));
        assert!(
            b.as_mut()
                .poll(&mut Context::from_waker(&b_waker))
                .is_pending(),
            "b must be refused while a holds the permit"
        );
        Poll::Pending
    }));
    let (_, a_waker) = waker();
    assert!(
        a.as_mut()
            .poll(&mut Context::from_waker(&a_waker))
            .is_pending()
    );
    b_woken.0.load(Ordering::Acquire)
}

#[test]
fn a_stream_refused_the_connections_permit_is_woken_when_a_poll_that_found_nothing_gives_it_back() {
    let conn = PullGate::new(1);
    let holder = PullGate::new(8);
    assert!(
        woken_after_a_poll_that_found_nothing((&conn, &holder), (&conn, &holder)) >= 1,
        "b never polled its own source, so nothing but the gate can wake it"
    );
}

#[test]
fn a_stream_refused_the_holders_permit_is_woken_when_a_poll_that_found_nothing_gives_it_back() {
    let (first, second) = (PullGate::new(1), PullGate::new(1));
    let holder = PullGate::new(1);
    assert!(
        woken_after_a_poll_that_found_nothing((&first, &holder), (&second, &holder)) >= 1,
        "b never polled its own source, so nothing but the gate can wake it"
    );
}

#[test]
fn a_poll_that_found_nothing_wakes_no_stream_that_was_not_refused() {
    // An idle stream (its poll found nothing and it waits on its source) is not woken by a permit
    // that held nothing: two idle streams must not wake each other for ever.
    let conn = PullGate::new(1);
    let holder = PullGate::new(8);
    let counters = Arc::new(Counters::default());
    let (idle_woken, idle_waker) = waker();
    let mut idle = Box::pin(pull::<()>(&conn, &holder, &counters, |_| Poll::Pending));
    assert!(
        idle.as_mut()
            .poll(&mut Context::from_waker(&idle_waker))
            .is_pending()
    );
    let (_, other_waker) = waker();
    let mut other = Box::pin(pull::<()>(&conn, &holder, &counters, |_| Poll::Pending));
    assert!(
        other
            .as_mut()
            .poll(&mut Context::from_waker(&other_waker))
            .is_pending()
    );
    assert_eq!(idle_woken.0.load(Ordering::Acquire), 0);
}

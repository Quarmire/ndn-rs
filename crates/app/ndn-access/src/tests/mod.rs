use ndn_refusal::{NextStep, Reason, Refused};

mod admit;
mod durable;
mod held;
mod keys;
mod lists;
mod opener;
mod rekey;
mod seal;
mod stopped;
mod wire;
mod world;

/// Assert `r` is refused with `class` `n`.
#[track_caller]
pub(crate) fn assert_reason<T: std::fmt::Debug>(r: Result<T, Refused>, class: NextStep, n: u8) {
    match r {
        Err(e) => assert_eq!(e.reason, Reason::new(class, n), "{}", e.why),
        Ok(v) => panic!("expected {class:?} {n}, got Ok({v:?})"),
    }
}

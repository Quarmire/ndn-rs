//! Unit tests (`docs/specs/join.md`, Tests).

mod invite;
mod join;
mod people;
mod records;
mod settle;
mod wire;
mod world;

use ndn_refusal::{NextStep, Reason, Refused};

/// `r` was refused for `class` `n`, saying why.
#[track_caller]
fn assert_reason<T: std::fmt::Debug>(r: Result<T, Refused>, class: NextStep, n: u8) -> Refused {
    let e = r.expect_err("refused");
    assert_eq!(e.reason, Reason::new(class, n), "{}", e.why);
    assert!(!e.why.is_empty());
    e
}

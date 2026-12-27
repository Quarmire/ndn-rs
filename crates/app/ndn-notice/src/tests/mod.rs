//! Unit tests (`docs/specs/notice.md`, Tests). c1 is `tests/corpus.rs`.

mod follow;
mod limits;
mod publish;
mod wire;
mod world;

use ndn_refusal::{NextStep, Reason, Refused};

/// `r` was refused for `class` `n`, saying why.
fn assert_reason<T: std::fmt::Debug>(r: Result<T, Refused>, class: NextStep, n: u8) {
    let e = r.expect_err("refused");
    assert_eq!(e.reason, Reason::new(class, n), "{}", e.why);
    assert!(!e.why.is_empty());
}

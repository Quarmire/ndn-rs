//! The reasons the client refuses with (`docs/specs/data-service.md`, Reasons).

use std::fmt::Display;

use ndn_refusal::{NextStep, Reason, Refused};

fn of(class: NextStep, n: u8, why: String) -> Refused {
    Refused {
        reason: Reason::new(class, n),
        why,
        retry_after_ms: None,
    }
}

/// `RetryLater` 134, as the channels' own: what ends one ends the other.
pub(crate) fn ended() -> Refused {
    let why = "the program that keeps your collections ended or was started again: open the \
               collection again, then read again";
    of(NextStep::RetryLater, 134, why.into())
}

/// `FixRequest` 197: what is asked doesn't go in one record.
pub(crate) fn too_long() -> Refused {
    let why = "this names more than one request may (1 MiB): ask for less at once";
    of(NextStep::FixRequest, 197, why.into())
}

/// `RetryLater` 192: the service doesn't take this program in.
pub(crate) fn no_service(e: impl Display) -> Refused {
    let why = format!(
        "the program that keeps your collections does not answer ({e}); try again once it runs"
    );
    of(NextStep::RetryLater, 192, why)
}

/// `Upgrade` 192: the two programs are of different versions.
pub(crate) fn upgrade(e: impl Display) -> Refused {
    let why = format!(
        "this program and the one that keeps your collections are of different versions ({e}); \
         restart ndn-data, then this program"
    );
    of(NextStep::Upgrade, 192, why)
}

/// `RetryLater` 199: a key the service hasn't told of, or no more.
pub(crate) fn unknown_key(key: impl Display) -> Refused {
    let why = format!("whether {key} may act is not known here; it is judged when it asks again");
    of(NextStep::RetryLater, 199, why)
}

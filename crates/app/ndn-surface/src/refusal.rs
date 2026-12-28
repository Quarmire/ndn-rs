//! The reasons a table refuses with (`docs/specs/join.md`, Told to another process; 224–239 in
//! each class). Each says why and what to do.

use ndn_refusal::{NextStep, Reason, Refused};

fn of(class: NextStep, n: u8, why: String) -> Refused {
    Refused {
        reason: Reason::new(class, n),
        why,
        retry_after_ms: None,
    }
}

/// `FixRequest` 224: a command is missing before this one.
pub(crate) fn gap(got: u64, expected: Option<u64>) -> Refused {
    let lacks = match expected {
        Some(n) => format!("the links' table was to be told {n} next, and was told {got}"),
        None => format!("the links' table knows nothing, and was told {got} of a former one"),
    };
    let what = "tell it everything anew, begun by a reset";
    of(NextStep::FixRequest, 224, format!("{lacks}; {what}"))
}

/// `FixRequest` 225: a command or a change that breaks its shape or its bounds.
pub(crate) fn malformed(why: impl std::fmt::Display) -> Refused {
    let what = "correct it, then tell everything anew, begun by a reset";
    of(
        NextStep::FixRequest,
        225,
        format!("{why}, so the links' table takes nothing of it; {what}"),
    )
}

/// `RetryLater` 224: nobody tells the table of this collection just now.
pub(crate) fn unknown(folder: &impl std::fmt::Display) -> Refused {
    let why =
        format!("no program on this device keeps {folder} just now; tell it again once one does");
    of(NextStep::RetryLater, 224, why)
}

/// `Upgrade` 224: a critical field or change this software doesn't know.
pub(crate) fn upgrade(typ: u64) -> Refused {
    let why = format!(
        "the links' table was told something of a newer version (type {typ:#04x}); restart the \
         program that keeps the links and the one that keeps the collections, both of one version"
    );
    of(NextStep::Upgrade, 224, why)
}

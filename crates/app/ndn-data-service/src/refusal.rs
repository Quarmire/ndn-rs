//! The reasons the service refuses with (`docs/specs/data-service.md`, Reasons; 192–223 in each
//! class). Each says why and what to do.

use std::fmt::Display;
use std::path::Path;

use ndn_packet::Name;
use ndn_refusal::{NextStep, Reason, Refused};

fn of(class: NextStep, n: u8, why: String) -> Refused {
    Refused {
        reason: Reason::new(class, n),
        why,
        retry_after_ms: None,
    }
}

/// `FixLocal` 192: another program has the store open.
pub(crate) fn store_taken(dir: &Path) -> Refused {
    let why = format!(
        "another program of this person keeps the collections in {} on this device; use that \
         one, or close it first",
        dir.display()
    );
    of(NextStep::FixLocal, 192, why)
}

/// `FixLocal` 193: too many collections of other people.
pub(crate) fn too_many(most: usize) -> Refused {
    let why = format!(
        "this device follows {most} collections of other people, the most its links can name; \
         leave one of them first"
    );
    of(NextStep::FixLocal, 193, why)
}

/// `FixLocal` 194: the store fails.
pub(crate) fn store_failed(what: impl Display, e: impl Display) -> Refused {
    let why = format!(
        "{what} ({e}); check that the disk is not full, that the directory belongs to you and \
         that no other program writes there, then start again"
    );
    of(NextStep::FixLocal, 194, why)
}

/// `FixLocal` 195: the agent gives something the collections can't be kept with.
pub(crate) fn agent_unfit(why: impl Display) -> Refused {
    let what = "restart the agent; if that does not help, pair this device again";
    of(NextStep::FixLocal, 195, format!("{why}; {what}"))
}

/// `RetryLater` 192: the service has ended, or is about to.
pub(crate) fn ended() -> Refused {
    let why = "the program that keeps the collections is ending; start it again, then ask again";
    of(NextStep::RetryLater, 192, why.into())
}

/// `RetryLater` 192: the forwarder doesn't take what is to be served.
pub(crate) fn no_forwarder(prefix: &Name, e: impl Display) -> Refused {
    let why = format!(
        "the forwarder does not take the name {prefix} ({e}), so nobody could fetch from here; \
         try again once it runs"
    );
    of(NextStep::RetryLater, 192, why)
}

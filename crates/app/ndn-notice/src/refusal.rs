//! The reasons this crate refuses with (`docs/specs/notice.md`, Reasons; 96–127 in each
//! class). Each says why and what to do; the class says the next step.

use ndn_packet::Name;
use ndn_refusal::{NextStep, Reason, Refused};

fn refused(class: NextStep, n: u8, why: String) -> Refused {
    Refused {
        reason: Reason::new(class, n),
        why,
        retry_after_ms: None,
    }
}

/// `FixRequest` 96: a malformed notice, or a bound broken.
pub(crate) fn malformed(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::FixRequest,
        96,
        format!("{why}; the notice is malformed, refuse it"),
    )
}

/// `FixRequest` 97: a Name the announcer may not list.
pub(crate) fn not_listable(name: &Name, why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::FixRequest,
        97,
        format!(
            "{name} may not be listed: {why}; list only full names of obj, pol, acl and key \
             versions, and only the collection's owner lists another person's"
        ),
    )
}

/// `Upgrade` 96: an unknown critical field in `NOTICE`.
pub(crate) fn upgrade(typ: u64) -> Refused {
    refused(
        NextStep::Upgrade,
        96,
        format!(
            "the notice carries the critical field 0x{typ:04X}, which this software does not \
             know; upgrade to read it"
        ),
    )
}

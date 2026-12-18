//! The reasons this crate refuses with (`docs/specs/policy.md`, Reasons; next-step.md §6,
//! numbers 32–63 of each class). Each says why and what to do.

use ndn_packet::Name;
use ndn_refusal::{NextStep, Reason, Refused};

pub(crate) fn refused(class: NextStep, n: u8, why: String) -> Refused {
    Refused {
        reason: Reason::new(class, n),
        why,
        retry_after_ms: None,
    }
}

/// `FixRequest` 36: a malformed `POLICY` or `CUT`, or a bound broken.
pub(crate) fn malformed(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::FixRequest,
        36,
        format!("{why}; the POLICY is not well-formed or breaks a bound (policy.md, Wire): fix it"),
    )
}

/// `FixRequest` 41: a `P_READMIT` names no entry of its version.
pub(crate) fn readmit_unnamed(person: &Name) -> Refused {
    refused(
        NextStep::FixRequest,
        41,
        format!(
            "the P_READMIT of {person} names no P_REMOVE entry (person, rid) of its own \
             version; carry the entry it lifts"
        ),
    )
}

/// `Upgrade` 32: an unknown critical field or role.
pub(crate) fn upgrade(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::Upgrade,
        32,
        format!("{why}; upgrade ndn-policy to read it"),
    )
}

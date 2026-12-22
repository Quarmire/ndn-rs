//! The reasons this crate refuses with (`docs/specs/access.md`, Reasons; 64–95 in each
//! class). Each says why and what to do; the class says the next step.

use ndn_refusal::{NextStep, Reason, Refused};

fn refused(class: NextStep, n: u8, why: String) -> Refused {
    Refused {
        reason: Reason::new(class, n),
        why,
        retry_after_ms: None,
    }
}

/// `FixRequest` 64: not a key packet (U0).
pub(crate) fn not_key_packet(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::FixRequest,
        64,
        format!("unwrap-not-key-packet: {why}; send the key packet, not the value"),
    )
}

/// `FixRequest` 65: a key packet and its list version of different owners or policies (U3).
pub(crate) fn list_mismatch(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::FixRequest,
        65,
        format!(
            "{why}; a key packet opens only under a list version of its own owner and policy, \
             so refuse it"
        ),
    )
}

/// `FixRequest` 66: a malformed `ACL`, `A_READERS`, `WRAPPED` or `HELD`, or a bound broken.
pub(crate) fn malformed(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::FixRequest,
        66,
        format!("{why}; the access wire is malformed, refuse it"),
    )
}

/// `FixRequest` 67: a sealed value that fails to open (`seal-tampered`).
pub(crate) fn seal_tampered(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::FixRequest,
        67,
        format!(
            "seal-tampered: {why}; the ciphertext was moved to another object, writer or list, \
             or damaged; fetch the version again from another holder"
        ),
    )
}

/// `FixRequest` 69: `forget` not allowed.
pub(crate) fn forget_not_allowed(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::FixRequest,
        69,
        format!(
            "{why}; retention forgets only payloads in pieces of data versions no head carries, \
             under KeepPolicy::Heads"
        ),
    )
}

/// `FixRequest` 70: `reversion` without a rotated key.
pub(crate) fn rotate_first(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::FixRequest,
        70,
        format!(
            "{why}; rotate first: generate and certify the new person key, then re-version \
             with it"
        ),
    )
}

/// `Upgrade` 64: an unknown critical field in `ACL`.
pub(crate) fn upgrade(typ: u64) -> Refused {
    refused(
        NextStep::Upgrade,
        64,
        format!(
            "the access list carries the critical field 0x{typ:04X}, which this software does \
             not know; upgrade to read it"
        ),
    )
}

/// `RetryLater` 64: not enough fresh hold proofs.
pub(crate) fn few_proofs(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::RetryLater,
        64,
        format!("{why}; not enough fresh proofs from lower-ranked holders; ask again"),
    )
}

/// `RetryLater` 65: the in-force heads name different lists (`seal`).
pub(crate) fn lists_disagree(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::RetryLater,
        65,
        format!("{why}; the owner's devices disagree on the list; wait for their merge"),
    )
}

/// `RetryLater` 66: the list is stale (`seal`).
pub(crate) fn stale(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::RetryLater,
        66,
        format!(
            "{why}; the list still wraps to a revoked key; wait for the owner to re-version it"
        ),
    )
}

/// `AskOwner` 64: `seal-not-a-reader`.
pub(crate) fn seal_not_a_reader(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::AskOwner,
        64,
        format!(
            "seal-not-a-reader: {why}; only readers of the list may write sealed values; ask \
             the owner to add you"
        ),
    )
}

/// `AskOwner` 65: a list change by a device whose person is not the policy's owner.
pub(crate) fn not_owner(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::AskOwner,
        65,
        format!("{why}; only the policy's owner changes its access list; ask the owner"),
    )
}

/// `AskOwner` 66: no access list (`seal`).
pub(crate) fn no_list(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::AskOwner,
        66,
        format!(
            "{why}; the policy has no access list, so nothing under it can be sealed; ask the \
             owner to create one"
        ),
    )
}

/// A failure of this device (`FixLocal` 1): the random source or the store.
pub(crate) fn local(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::FixLocal,
        1,
        format!("{why}; repair this device's platform or store and try again"),
    )
}

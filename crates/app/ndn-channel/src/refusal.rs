//! The reasons this crate refuses with (128–159 in each class). Each says why and what to do; the
//! class says the next step.

use ndn_refusal::{NextStep, Reason, Refused};

use crate::wire::WireError;

fn refused(class: NextStep, n: u8, why: String) -> Refused {
    Refused {
        reason: Reason::new(class, n),
        why,
        retry_after_ms: None,
    }
}

/// `RetryLater` 128: it is not decided who may take part.
pub(crate) fn undecided(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::RetryLater,
        128,
        format!("{why}; nobody's right to take part is known until it is, so try again then"),
    )
}

/// `RetryLater` 130: a device this one does not know yet, or that did not answer.
pub(crate) fn unknown_device(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::RetryLater,
        130,
        format!("{why}; it is asked again at its next announce"),
    )
}

/// `AskOwner` 130: the sender may no longer write here.
pub(crate) fn sender_lost(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::AskOwner,
        130,
        format!("{why}; it is heard again when the owner lets it write or it renews"),
    )
}

/// A sender's answer that cannot be read: `Upgrade` 128 for an unknown critical field,
/// `RetryLater` 133 for one that makes no sense.
pub(crate) fn unreadable(error: &WireError) -> Refused {
    match error {
        WireError::UnknownCritical(_) => refused(
            NextStep::Upgrade,
            128,
            format!("{error}; upgrade to hear this sender"),
        ),
        _ => refused(
            NextStep::RetryLater,
            133,
            format!("the sender's answer made no sense: {error}; it is asked again"),
        ),
    }
}

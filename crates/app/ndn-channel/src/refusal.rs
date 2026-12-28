//! The reasons this crate refuses with (128–159 in each class). Each says why and what to do; the
//! class says the next step.

use std::time::Duration;

use ndn_packet::Name;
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
#[cfg_attr(not(test), expect(dead_code, reason = "the core refuses with it"))]
pub(crate) fn undecided(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::RetryLater,
        128,
        format!("{why}; nobody's right to take part is known until it is, so try again then"),
    )
}

/// `RetryLater` 129: this process queues as many octets of large messages as it may.
pub(crate) fn large_wait(queued: usize, retry: Duration) -> Refused {
    Refused {
        retry_after_ms: Some(u32::try_from(retry.as_millis()).unwrap_or(u32::MAX)),
        ..refused(
            NextStep::RetryLater,
            129,
            format!(
                "{queued} octets of messages larger than one frame wait to be sent, as many as \
                 one process may queue; emit again when some have left"
            ),
        )
    }
}

/// `RetryLater` 130: a device this one does not know yet, or that did not answer.
pub(crate) fn unknown_device(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::RetryLater,
        130,
        format!("{why}; it is asked again at its next announce"),
    )
}

/// `RetryLater` 130: a sender whose session ran out and was not renewed.
pub(crate) fn lapsed(device: &Name) -> Refused {
    unknown_device(format_args!(
        "the session of {device} ran out and it answered no renewal"
    ))
}

/// `RetryLater` 131: nothing came over the path to the sender.
pub(crate) fn no_path(device: &Name, within: Duration) -> Refused {
    refused(
        NextStep::RetryLater,
        131,
        format!(
            "nothing of {device} came within {} s of its session: a forwarder on the way carries \
             no channel frames (update it), or the first frames were lost; the device is asked \
             again at its next announce",
            within.as_secs()
        ),
    )
}

/// `RetryLater` 132: what the sender's frames are proven by stopped, or was not its own.
pub(crate) fn unproven(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::RetryLater,
        132,
        format!("{why}; the sender is asked again at its next announce"),
    )
}

/// `RetryLater` 133: the sender closed its channel.
pub(crate) fn sender_closed(device: &Name) -> Refused {
    refused(
        NextStep::RetryLater,
        133,
        format!("{device} closed its channel; it is heard again when it opens another"),
    )
}

/// `RetryLater` 133: the sender's answer contradicts what it said before.
pub(crate) fn senseless(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::RetryLater,
        133,
        format!("the sender's answer made no sense: {why}; it is asked again"),
    )
}

/// `FixRequest` 128: `what` is `size`, over its limit.
pub(crate) fn too_large(what: &str, size: usize, limit: usize) -> Refused {
    refused(
        NextStep::FixRequest,
        128,
        format!("too large: the {what} is {size} and the limit is {limit}; send less"),
    )
}

/// `AskOwner` 128: this device may not write here.
pub(crate) fn may_not_write(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::AskOwner,
        128,
        format!("{why}, so this device may not send here; ask the owner to add you"),
    )
}

/// `FixLocal` 128: this device's connection carries no channel frames, or no ordered stream.
pub(crate) fn no_channel_frames(what: &str) -> Refused {
    refused(
        NextStep::FixLocal,
        128,
        format!(
            "this device's connection to its forwarder carries no {what}, which live data needs; \
             connect to a forwarder that carries channel frames on datagrams and on a stream"
        ),
    )
}

/// `FixLocal` 128: the channels of this process are closed.
pub(crate) fn closed() -> Refused {
    refused(
        NextStep::FixLocal,
        128,
        "the channels of this process are closed; open them again to send or listen".into(),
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
#[cfg_attr(not(test), expect(dead_code, reason = "the ask reads an answer"))]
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

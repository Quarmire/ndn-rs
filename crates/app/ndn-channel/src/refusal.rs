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
pub(crate) fn undecided(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::RetryLater,
        128,
        format!("{why}; nobody's right to take part is known until it is, so try again then"),
    )
}

/// `RetryLater` 128: newer rules fell with a device the owner removed or lost.
pub(crate) fn rules_fell(owner: &Name) -> Refused {
    refused(
        NextStep::RetryLater,
        128,
        format!(
            "{owner} changed their devices. One of them has to confirm this collection's rules \
             before you can go on; that happens by itself once it is connected. If this stays so, \
             ask {owner} for a new code"
        ),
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

/// Whether `why` ended a session whose sender did not say so: it may be there and be heard over
/// another path.
pub(crate) fn lost(why: &Refused) -> bool {
    why.next() == NextStep::RetryLater && matches!(why.reason.n(), 131 | 132)
}

/// `RetryLater` 131: nothing came over the path to the sender.
pub(crate) fn no_path(device: &Name, within: Duration) -> Refused {
    refused(
        NextStep::RetryLater,
        131,
        format!(
            "nothing of {device} came within {} s of its session: a forwarder on the way carries \
             no channel frames (update it), or the first frames were lost; the device is asked \
             again",
            within.as_secs()
        ),
    )
}

/// `RetryLater` 132: what the sender's frames are proven by stopped, or was not its own.
pub(crate) fn unproven(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::RetryLater,
        132,
        format!("{why}; the sender is asked again"),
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

/// `RetryLater` 134: the connection these channels ran over ended.
pub(crate) fn connection_ended() -> Refused {
    refused(
        NextStep::RetryLater,
        134,
        "the connection to your identity's network ended (ndn-agent stopped or was restarted): open \
         it again, then read again"
            .into(),
    )
}

/// `FixRequest` 128: a collection of an owner whose name means only this host, or its neighbours.
pub(crate) fn host_scoped(owner: &Name) -> Refused {
    refused(
        NextStep::FixRequest,
        128,
        format!(
            "{owner} is a name of this host or its neighbours and no person's, so nobody else could \
             take part; name the collection's owner"
        ),
    )
}

/// `FixRequest` 129: single packets only on the way to a sender.
pub(crate) fn no_stream(device: &Name) -> Refused {
    refused(
        NextStep::FixRequest,
        129,
        format!(
            "the network between this device and {device} carries single packets only; connect by a \
             link, or put the value"
        ),
    )
}

/// `FixRequest` 128: a path of `size` octets.
pub(crate) fn path_too_long(size: usize, limit: usize) -> Refused {
    refused(
        NextStep::FixRequest,
        128,
        format!("too large: the path is {size} and the limit is {limit}; use a shorter one"),
    )
}

/// `FixRequest` 130: `what` is `size`, over its limit.
pub(crate) fn too_large(what: &str, size: usize, limit: usize) -> Refused {
    refused(
        NextStep::FixRequest,
        130,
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

/// `AskOwner` 129: this person may not read here.
pub(crate) fn may_not_read(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::AskOwner,
        129,
        format!("{why}, so nothing here can be read; ask the owner to add you"),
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

/// `FixLocal` 128: the forwarder did not take a prefix this process must hear.
pub(crate) fn not_registered(prefix: &Name, why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::FixLocal,
        128,
        format!(
            "this device's forwarder did not register {prefix} ({why}), and live data needs it; see \
             that the forwarder runs and lets this program register names"
        ),
    )
}

/// `FixLocal` 128: this device cannot write its own ask.
pub(crate) fn own_ask(why: &impl std::fmt::Display) -> Refused {
    refused(
        NextStep::FixLocal,
        128,
        format!("this device's ask cannot be written: {why}; see its certificate and its key"),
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

//! The reasons this crate refuses with (`docs/specs/join.md`, Reasons; 160–191 in each class).
//! Each says why and what to do; the class says the next step.

use ndn_packet::Name;
use ndn_refusal::{NextStep, Reason, Refused};

/// The reasons an answer carries, each a number of its class.
pub(crate) const CONFLICT: Reason = Reason::new(NextStep::FixRequest, 163);
pub(crate) const LATER: Reason = Reason::new(NextStep::RetryLater, 162);
pub(crate) const USED: Reason = Reason::new(NextStep::AskInviter, 160);
pub(crate) const EXPIRED: Reason = Reason::new(NextStep::AskInviter, 161);
pub(crate) const CLOSED: Reason = Reason::new(NextStep::AskInviter, 162);
pub(crate) const LET_GO: Reason = Reason::new(NextStep::AskInviter, 165);
pub(crate) const FOR_ANOTHER: Reason = Reason::new(NextStep::AskInviter, 166);
pub(crate) const NO_WRITING_DEVICE: Reason = Reason::new(NextStep::UseOtherDevice, 160);

pub(crate) fn refused(reason: Reason, why: String) -> Refused {
    Refused {
        reason,
        why,
        retry_after_ms: None,
    }
}

fn of(class: NextStep, n: u8, why: String) -> Refused {
    refused(Reason::new(class, n), why)
}

/// Whether `e` is `class` `n`.
pub(crate) fn is(e: &Refused, class: NextStep, n: u8) -> bool {
    e.reason == Reason::new(class, n)
}

/// `FixRequest` 160: the code doesn't read.
pub(crate) fn unread(why: impl std::fmt::Display) -> Refused {
    of(NextStep::FixRequest, 160, why.to_string())
}

/// `FixRequest` 161: the code is for a collection of this person's own.
pub(crate) fn own_code(device: &Name) -> Refused {
    of(
        NextStep::FixRequest,
        161,
        format!("{device} is a device of yours, so what the code is for is yours already"),
    )
}

/// `FixRequest` 162: an offer this collection or device can't make, or no such code.
pub(crate) fn bad_offer(why: impl std::fmt::Display) -> Refused {
    of(NextStep::FixRequest, 162, why.to_string())
}

/// `FixRequest` 163: the asker's person conflicts with what this device trusts.
pub(crate) fn conflict(why: impl std::fmt::Display) -> Refused {
    refused(CONFLICT, why.to_string())
}

/// `FixLocal` 160: the record at `at` can't be read or synced.
pub(crate) fn record(at: &Name, why: impl std::fmt::Display) -> Refused {
    of(
        NextStep::FixLocal,
        160,
        format!(
            "the record {at} of codes and joins {why}; repair this device's store, or remove that \
             record and make a new code"
        ),
    )
}

/// `FixLocal` 161: this device can't show who it is.
pub(crate) fn setup(why: impl std::fmt::Display) -> Refused {
    of(
        NextStep::FixLocal,
        161,
        format!("this device can't show who it is: {why}"),
    )
}

/// `RetryLater` 160: nothing to put in a code as first contact.
pub(crate) fn no_address() -> Refused {
    of(
        NextStep::RetryLater,
        160,
        "this device has no address others can reach; connect it to a network".into(),
    )
}

/// `RetryLater` 161: the inviter doesn't answer.
pub(crate) fn no_answer(device: &Name) -> Refused {
    of(
        NextStep::RetryLater,
        161,
        format!(
            "{device}, which made the code, doesn't answer (off, or not reachable from here). Try \
             the same code again later; if it was given to you more than a day ago, ask for a new \
             one"
        ),
    )
}

/// `RetryLater` 161: answers came, and none is signed by the inviter as it came.
pub(crate) fn unverified_answer(device: &Name) -> Refused {
    of(
        NextStep::RetryLater,
        161,
        format!(
            "{device}, which made the code, was asked, and what came back couldn't be verified as \
             its answer: it was changed on the way. Nothing was taken in, and the code stays good. \
             Try the same code again later, or over another network"
        ),
    )
}

/// `RetryLater` 162: this device can't let anyone in just now.
pub(crate) fn not_now(why: impl std::fmt::Display) -> Refused {
    refused(LATER, why.to_string())
}

/// `RetryLater` 164: `what`, a part of this device, didn't answer within `most`.
pub(crate) fn slow(what: &str, most: std::time::Duration) -> Refused {
    local_wait(format_args!(
        "{what} didn't answer within {} seconds; try again, and if it stays so, restart it",
        most.as_secs()
    ))
}

/// `RetryLater` 164: this device's codes and joins were closed meanwhile.
pub(crate) fn stopped() -> Refused {
    local_wait("this device is closing its codes and joins; try again once it runs again")
}

/// `RetryLater` 164: this device waits for something of its own.
pub(crate) fn local_wait(why: impl std::fmt::Display) -> Refused {
    of(NextStep::RetryLater, 164, why.to_string())
}

/// `RetryLater` 162, as the owner sees it: their devices disagree about `person`.
pub(crate) fn settle_it(person: &Name) -> Refused {
    not_now(format_args!(
        "your devices changed who is in this collection in different ways, and only one of the \
         lists names {person}; look at both lists and settle it"
    ))
}

/// `RetryLater` 162, as the owner sees it: the list can't be made whole without `person`'s key.
pub(crate) fn no_key_here(person: &Name) -> Refused {
    not_now(format_args!(
        "somebody let in can't read yet: the list is made anew for them once the key of {person} \
         is here, which comes when a device of theirs can be reached"
    ))
}

/// What a joiner is told of a split.
pub(crate) const SPLIT: &str =
    "its owner's devices disagree on who is in it, and have yet to settle it";

/// What `e` of the lists and policies says to a person: where its text is for a program, this
/// crate's words. `own`: to the owner.
pub(crate) fn words(e: &Refused, own: bool) -> String {
    let split = match own {
        true => {
            "your devices changed who is in this collection in different ways; look at both \
             lists and settle it"
        }
        false => SPLIT,
    };
    let of_retry = match (e.reason.next(), e.reason.n()) {
        (NextStep::RetryLater, n) => n,
        _ => return e.why.clone(),
    };
    let said = match of_retry {
        65 => split,
        66 => "its list of readers is out of date, and a new one is awaited",
        67 => "something of its lists or keys is still to be fetched",
        68 => "the newest changes of its owner's devices aren't checked yet",
        70 => "it is on hold until its owner's devices restate what a revoked one had changed",
        _ => return e.why.clone(),
    };
    said.to_string()
}

/// `FixLocal` 162: the forwarder doesn't take this device's name for asks.
pub(crate) fn forwarder(why: impl std::fmt::Display) -> Refused {
    of(
        NextStep::FixLocal,
        162,
        format!(
            "the forwarder doesn't take this device's name for asks ({why}); check the \
                 connection to it"
        ),
    )
}

/// `RetryLater` 163: let in, and not usable here yet.
pub(crate) fn not_usable(why: impl std::fmt::Display) -> Refused {
    of(
        NextStep::RetryLater,
        163,
        format!(
            "you are let in, but the collection can't be used here yet: {why}; it is followed, and \
             goes on by itself"
        ),
    )
}

/// `RetryLater` 163: let in, and the host has not taken the inviter in.
pub(crate) fn not_taken_in(person: &Name) -> Refused {
    of(
        NextStep::RetryLater,
        163,
        format!(
            "you are let in, but this device didn't take in {person} within 5 seconds; try the \
             same code again"
        ),
    )
}

/// `AskOwner` 160: the collection is another person's.
pub(crate) fn not_owner(owner: &Name) -> Refused {
    of(
        NextStep::AskOwner,
        160,
        format!("the collection is {owner}'s, and only {owner} invites into it"),
    )
}

/// `AskInviter` 163: what answered isn't who the code names.
pub(crate) fn not_the_inviter(why: impl std::fmt::Display) -> Refused {
    of(
        NextStep::AskInviter,
        163,
        format!(
            "what answered isn't who the code names ({why}); nothing was taken in. Don't use this \
             code again, and ask for a new one"
        ),
    )
}

/// `AskInviter` 164: the inviter's name conflicts with one trusted here.
pub(crate) fn inviter_conflicts(why: impl std::fmt::Display) -> Refused {
    of(
        NextStep::AskInviter,
        164,
        format!("the inviter's name {why}, so taking it in would let one person speak for another"),
    )
}

/// `AskOwner` 161: the code's root key isn't the one known here for its person.
pub(crate) fn another_line(person: &Name) -> Refused {
    of(
        NextStep::AskOwner,
        161,
        format!(
            "{person} is known here under another key than the code's. This device asks you \
             whether they recovered their identity or have a new device; once you said yes there, \
             use the same code again"
        ),
    )
}

/// `FixRequest` 163, as the inviter sees it: `person` came under another root key, by a line that
/// can't be checked here.
pub(crate) fn type_theirs(person: &Name) -> Refused {
    conflict(format_args!(
        "{person} is known here under another key than the one they came with. If they recovered \
         their identity, ask them for a code of theirs and type it here: this device then asks \
         you whether it is them"
    ))
}

/// `AskInviter` 165, as the inviter sees it: `person` tried and was let go.
pub(crate) fn let_go_tried(person: &Name) -> Refused {
    refused(
        LET_GO,
        format!(
            "{person} tried this code, and was let go of the collection; an ordinary code never \
             lets them back in. If you want them back, make a code that invites them back by name"
        ),
    )
}

/// `AskInviter` 166, as the inviter sees it: `person` tried a code that brings back `meant`.
pub(crate) fn for_another(person: &Name, meant: &Name) -> Refused {
    refused(
        FOR_ANOTHER,
        format!(
            "{person} tried this code, which brings back {meant} and nobody else; make {person} a \
             code of their own if you want them in"
        ),
    )
}

/// `UseOtherDevice` 160: a device that may not sign its person's versions.
pub(crate) fn no_writing_device(device: &Name) -> Refused {
    refused(
        NO_WRITING_DEVICE,
        format!(
            "{device} is a guest or node device, which signs nothing of its person's; use an admin \
             or member device"
        ),
    )
}

/// `Upgrade` 160: an unknown critical field.
pub(crate) fn upgrade(typ: u64) -> Refused {
    of(
        NextStep::Upgrade,
        160,
        format!(
            "the answer carries the critical field 0x{typ:04X}, which this software does not know"
        ),
    )
}

/// A reason an answer of `device` carried, in this device's own words; a number it does not
/// know is shown by its class alone.
pub(crate) fn from_wire(device: &Name, r: Reason) -> Refused {
    let why = match r {
        USED => "the code was used already, by another device or person; ask for a new one".into(),
        EXPIRED => "the code has expired; ask for a new one".into(),
        CLOSED => "the code was withdrawn; ask for a new one".into(),
        LET_GO => "you were let go of this collection; ask to be invited back".into(),
        FOR_ANOTHER => {
            "the code was made for somebody else; ask the inviter for one of your own".into()
        }
        LATER => format!("{device} can't let anyone in just now; the same code works later"),
        CONFLICT => format!(
            "{device} doesn't take in your person: its name lies above, below or beside one \
             trusted there, it is known there under another key, or this device's credentials are \
             older than what is known there. If you recovered your identity, make a code of yours \
             and ask them to type it; else refresh or renew this device, or join as another person"
        ),
        NO_WRITING_DEVICE => {
            "this is a guest or node device; join from an admin or member device of yours".into()
        }
        r => format!("{device} refused: {}", r.next().text()),
    };
    refused(r, why)
}

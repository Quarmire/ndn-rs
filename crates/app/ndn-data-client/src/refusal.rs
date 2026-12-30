//! The reasons the client refuses with (`docs/specs/data-service.md`, Reasons).

use std::fmt::Display;

use ndn_packet::Name;
use ndn_packet::fields::FieldError;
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
    let why = "the connection to the program that keeps your collections ended: that program was \
               started again, or this one read nothing for a while; do the same again";
    of(NextStep::RetryLater, 134, why.into())
}

/// `FixRequest` 197: what is asked doesn't go in one record.
pub(crate) fn too_long() -> Refused {
    let why = "this names more than one request may (1 MiB): ask for less at once";
    of(NextStep::FixRequest, 197, why.into())
}

/// `FixRequest` 194: closed with something still open.
pub(crate) fn in_use() -> Refused {
    let why = "a collection of this session is still in use: let go of it, and the session closes \
               by itself";
    of(NextStep::FixRequest, 194, why.into())
}

/// `RetryLater` 67: something of the collection of `owner` stands here, and neither what nor
/// where can be read. Nothing is known to stand at the path asked for, but it may be this.
pub fn hidden(owner: &Name) -> Refused {
    let why = format!(
        "something in this collection can't be opened on this device yet, and it may be what you \
         look for: don't take it for empty. The key is asked for, and comes once a device of \
         {owner} that has it is on; if none has it any more, whoever can still read it has to save \
         it again"
    );
    of(NextStep::RetryLater, 67, why)
}

/// `FixRequest` 200: a name that is no collection's.
pub fn not_a_collection() -> Refused {
    let why = "this is no collection's name; take one from the collections kept here";
    of(NextStep::FixRequest, 200, why.into())
}

/// `FixRequest` 204: a value of nothing.
pub(crate) fn nothing_to_save() -> Refused {
    let why = "a value of no octets is how something is removed; remove it, or save at least one \
               octet";
    of(NextStep::FixRequest, 204, why.into())
}

/// `FixRequest` 207: a stream of a session this program closed.
pub(crate) fn closed() -> Refused {
    let why = "this program closed its session with the collections; open another one to go on";
    of(NextStep::FixRequest, 207, why.into())
}

/// `FixLocal` 197: nobody said how to have live data.
pub(crate) fn no_live() -> Refused {
    let why = "this program was given no connection for live data, so it can only save and read; \
               update it, or start it as an app of your agent's";
    of(NextStep::FixLocal, 197, why.into())
}

/// `FixLocal` 198: the system gives no random octets.
pub(crate) fn no_random(e: impl Display) -> Refused {
    let why = format!(
        "the system's random source failed ({e}), and nothing can be saved or made without it; \
         repair this system, then try again"
    );
    of(NextStep::FixLocal, 198, why)
}

/// `RetryLater` 195: a code nobody can show any more.
pub(crate) fn code_not_shown() -> Refused {
    let why = "the program that keeps your collections ended before it could show the code: close \
               it in the list of codes if it is there, then make a new one";
    of(NextStep::RetryLater, 195, why.into())
}

/// `RetryLater` 196: a write of which nobody heard, or that nobody remembers.
pub fn not_known_if_saved() -> Refused {
    let why = "it is not known whether this was saved; read what stands there, then decide \
               whether to save it again";
    of(NextStep::RetryLater, 196, why.into())
}

/// `RetryLater` 192: the service doesn't take this program in.
pub(crate) fn no_service(e: impl Display) -> Refused {
    let why = format!(
        "the program that keeps your collections does not answer ({e}); try again once it runs"
    );
    of(NextStep::RetryLater, 192, why)
}

/// `Upgrade` 192: the two programs don't understand each other, and which one is behind can't be
/// told.
pub fn upgrade(e: impl Display) -> Refused {
    let why = format!(
        "this app and ndn-agent, which keeps your collections, are of different versions ({e}); \
         update both, then start this app again"
    );
    of(NextStep::Upgrade, 192, why)
}

/// `Upgrade` 192: the service is the newer one.
pub fn old_app(e: impl Display) -> Refused {
    let why = format!(
        "ndn-agent, which keeps your collections, is newer than this app knows ({e}); update the \
         app"
    );
    of(NextStep::Upgrade, 192, why)
}

/// `Upgrade` 192: the app is the newer one.
pub fn old_service(e: impl Display) -> Refused {
    let why = format!(
        "this app is newer than ndn-agent, which keeps your collections ({e}); update ndn-agent, \
         then start this app again"
    );
    of(NextStep::Upgrade, 192, why)
}

/// `Upgrade` 192: something of the service's can't be read.
pub(crate) fn unread(e: FieldError) -> Refused {
    match e {
        FieldError::Unknown(_) => old_app(e),
        FieldError::Shape(_) => upgrade(e),
    }
}

/// `RetryLater` 199: a key the service hasn't told of, or no more.
pub(crate) fn unknown_key(key: impl Display) -> Refused {
    let why = format!("whether {key} may act is not known here; it is judged when it asks again");
    of(NextStep::RetryLater, 199, why)
}

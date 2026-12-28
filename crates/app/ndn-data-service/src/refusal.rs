//! The reasons the service refuses with (`docs/specs/data-service.md`, Reasons; 192–223 in each
//! class). Each says why and what to do.

use std::fmt::Display;
use std::path::Path;

use ndn_packet::Name;
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_security::FOLLOWED_GROUPS_MAX;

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

/// `FixLocal` 193: too many collections.
pub(crate) fn too_many() -> Refused {
    let why = format!(
        "this device keeps {FOLLOWED_GROUPS_MAX} collections up to date, the most its links can \
         name; leave one of them first, or use another device for this one"
    );
    of(NextStep::FixLocal, 193, why)
}

/// `FixLocal` 193: the names are too long together.
pub(crate) fn too_long() -> Refused {
    let why = "the names of the collections this device keeps up to date are too long together \
               for its links to name one more; leave one of them first, or use another device \
               for this one";
    of(NextStep::FixLocal, 193, why.into())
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

/// `RetryLater` 192: the agent doesn't say who a program is.
pub(crate) fn agent_silent() -> Refused {
    let why = "your agent did not say in time which program this is; try again, and restart the \
               agent if this stays so";
    of(NextStep::RetryLater, 192, why.into())
}

/// `RetryLater` 194: a program asked for more than it has room for.
pub(crate) fn no_room() -> Refused {
    let why = "too much is asked for at once: read the answers that are on their way, then ask \
               again";
    of(NextStep::RetryLater, 194, why.into())
}

/// `Upgrade` 192: a program of another version.
pub(crate) fn other_version(e: impl Display) -> Refused {
    let why = format!(
        "this program and the one that keeps your collections are of different versions ({e}); \
         restart ndn-data, then this program"
    );
    of(NextStep::Upgrade, 192, why)
}

/// `FixRequest` 196: a version of another collection, or none.
pub(crate) fn not_in_it(v: &Name) -> Refused {
    let why = format!(
        "{v} is no version of something kept in this collection; read what stands there, and ask \
         for one of those"
    );
    of(NextStep::FixRequest, 196, why)
}

/// `FixRequest` 198: a pass of another program.
pub(crate) fn not_its_pass() -> Refused {
    let why = "the agent gave this pass to another program; get one of your own from the agent, \
               and use it from the program that asked for it";
    of(NextStep::FixRequest, 198, why.into())
}

/// `FixRequest` 199: too many collections in one session.
pub(crate) fn too_many_open() -> Refused {
    let why = "one session is told of 256 collections at most; use a second session for more";
    of(NextStep::FixRequest, 199, why.into())
}

/// `FixRequest` 193: a private collection has one person.
pub(crate) fn private() -> Refused {
    let why = "only you can be in a private collection, so nobody is invited to it; make a \
               shared one and invite them there";
    of(NextStep::FixRequest, 193, why.into())
}

/// `FixRequest` 195: a split is settled among whom its lists name.
pub(crate) fn in_no_list(who: &Name) -> Refused {
    let why = format!(
        "{who} is in none of the lists this split is between; settle it without them, then \
         invite them"
    );
    of(NextStep::FixRequest, 195, why)
}

/// `RetryLater` 198: the split is no more, and somebody else is in.
pub(crate) fn settled_otherwise() -> Refused {
    let why = "who is in this collection was settled meanwhile, on this or another device, and \
               not as you say; look who is in now";
    of(NextStep::RetryLater, 198, why.into())
}

/// `RetryLater` 197: nobody gives a person's trust context as it is now.
pub(crate) fn not_fresh(person: &Name, e: impl Display) -> Refused {
    let why = format!(
        "whom {person} trusts now is not known here ({e}), so nothing that needs it is done; it \
         is asked again once this device is connected"
    );
    of(NextStep::RetryLater, 197, why)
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

//! The reasons the service refuses with (`docs/specs/data-service.md`, Reasons; 192–223 in each
//! class). Each says why and what to do.

use std::collections::BTreeSet;
use std::fmt::Display;
use std::path::Path;

pub(crate) use ndn_data_client::refusal::{
    hidden, not_a_collection, not_known_if_saved, old_app, old_service, upgrade,
};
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

/// `FixLocal` 193: too many people in all the collections.
pub(crate) fn too_crowded(most: usize) -> Refused {
    let why = format!(
        "with this collection more than {most} people would be in the collections this device \
         keeps up to date; leave one of them first, or use another device for this one"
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

/// `FixLocal` 194: something couldn't be written to the disk, and the service ends for it.
pub(crate) fn not_on_disk(full: bool) -> Refused {
    let why = if full {
        "the disk is full, and what was to be saved now is not saved; make room on the disk, \
         then save again; if it still fails, open the program again"
    } else {
        "the disk could not be written to, and what was to be saved now is not saved; save it \
         again. If it still fails, check that the disk is not full or read-only and that the \
         directory of your collections belongs to you, then open the program again"
    };
    of(NextStep::FixLocal, 194, why.into())
}

/// `RetryLater` 192: this device is getting another key.
pub(crate) fn recovering() -> Refused {
    let why = "your identity is being recovered; save again when it is done";
    of(NextStep::RetryLater, 192, why.into())
}

/// `RetryLater` 192: which collections there are isn't all known here yet.
pub(crate) fn not_all_read() -> Refused {
    let why = "the list of your collections is not all read here yet; ask again soon";
    of(NextStep::RetryLater, 192, why.into())
}

/// `RetryLater` 192: what a revoked key of this person signed isn't signed anew yet.
pub(crate) fn not_anew_yet() -> Refused {
    let why = "what you share is being signed anew after a recovery or a removal; save again soon";
    of(NextStep::RetryLater, 192, why.into())
}

/// The day of `ms` in UTC.
fn day(ms: u64) -> String {
    let at = ndn_security::iso8601::format_iso_basic(ms.saturating_mul(1_000_000));
    let digits = |r: std::ops::Range<usize>| String::from_utf8_lossy(&at[r]).into_owned();
    format!("{}-{}-{} (UTC)", digits(0..4), digits(4..6), digits(6..8))
}

/// What of a device whose key is revoked is on no other one. Without the moment it was lost
/// nothing it signed is written anew.
fn only_here(since: Option<u64>) -> String {
    match since {
        Some(ms) => format!("What you saved here since {}", day(ms)),
        None => "What you saved here".to_owned(),
    }
}

/// `FixLocal` 202: this device's key is revoked. `since`: when the device was lost, if that was
/// said.
pub(crate) fn removed(since: Option<u64>) -> Refused {
    let why = format!(
        "this device was removed from your devices, so nobody would take what is saved here. Pair \
         it again with one of them. {} isn't on your other devices either: save it again after \
         pairing",
        only_here(since)
    );
    of(NextStep::FixLocal, 202, why)
}

/// `FixLocal` 202: the same, by a recovery on another device that began at `since`.
pub(crate) fn recovered_elsewhere(since: Option<u64>) -> Refused {
    let why = format!(
        "your identity was recovered on another device, so nobody would take what is saved here. \
         Pair this device with that one again. {} isn't on your other devices yet: look whether \
         it is there after pairing, and save it again if not",
        only_here(since)
    );
    of(NextStep::FixLocal, 202, why)
}

/// As [`not_on_disk`], for the program that runs the service itself: nothing else starts it again.
pub(crate) fn not_on_disk_within(full: bool) -> Refused {
    let why = if full {
        "the disk is full, and what was to be saved last is not saved; make room on the disk, \
         open your collections again in this app, then save again"
    } else {
        "the disk could not be written to, and what was to be saved last is not saved; open your \
         collections again in this app, then save again. If that stays so, check that the disk is \
         not full or read-only and that the directory of your collections belongs to you"
    };
    of(NextStep::FixLocal, 194, why.into())
}

/// `FixRequest` 207, as the client's own: the program closed the service it runs.
pub(crate) fn closed_within() -> Refused {
    let why = "this person's collections were closed in this app; open them again to go on";
    of(NextStep::FixRequest, 207, why.into())
}

/// `FixLocal` 195: the agent gives something the collections can't be kept with.
pub(crate) fn agent_unfit(why: impl Display) -> Refused {
    let what = "restart the agent; if that does not help, pair this device again";
    of(NextStep::FixLocal, 195, format!("{why}; {what}"))
}

/// `RetryLater` 128, as the channels' own: a revocation names versions that aren't here.
pub(crate) fn on_hold() -> Refused {
    let why = "a revocation names versions of this collection that are not here yet, and until \
               they are nobody knows what stands in it; try again then";
    of(NextStep::RetryLater, 128, why.into())
}

/// `RetryLater` 128, as the channels' own: no rules of the collection are in force here.
pub(crate) fn no_rules(owner: &Name, own: bool) -> Refused {
    let why = match own {
        true => "the rules of this collection are not here yet; try again later. If this stays \
                 so, make it again"
            .into(),
        false => format!(
            "the rules of this collection are not here yet; try again later. If this stays so, \
             ask {owner} for a new code"
        ),
    };
    of(NextStep::RetryLater, 128, why)
}

/// `RetryLater` 128, as the channels' own: newer rules fell with a device the owner removed or
/// lost.
pub(crate) fn rules_fell(owner: &Name) -> Refused {
    let why = format!(
        "{owner} changed their devices. One of them has to confirm this collection's rules before \
         you can go on; that happens by itself once it is connected. If this stays so, ask \
         {owner} for a new code"
    );
    of(NextStep::RetryLater, 128, why)
}

/// `AskOwner` 128, as the channels' own: this person writes nowhere in it.
pub(crate) fn may_not_write() -> Refused {
    let why = "you may read this collection and not write in it; ask its owner to let you write";
    of(NextStep::AskOwner, 128, why.into())
}

/// `FixRequest` 128: a path nothing can lie at.
pub(crate) fn bad_path(octets: usize) -> Refused {
    let why = format!("a path has 1 to 255 octets, and this one has {octets}; use a shorter one");
    of(NextStep::FixRequest, 128, why)
}

/// `FixRequest` 192: a path the agent signs nothing at.
pub(crate) fn key_in_path() -> Refused {
    let why = "a path can't have a part named exactly KEY: below that name lie only \
               certificates; use another word, for instance Key";
    of(NextStep::FixRequest, 192, why.into())
}

/// `FixRequest` 130, as the channels' own: a value too large.
pub(crate) fn too_large(octets: usize) -> Refused {
    let why = format!(
        "a value has at most 64 MiB, and this one has {} MiB; save it in parts, each at a path of \
         its own",
        octets >> 20
    );
    of(NextStep::FixRequest, 130, why)
}

/// `FixRequest` 201: the same write asked for again with something else.
pub(crate) fn other_value() -> Refused {
    let why = "this write was asked for before with another value; save the new value as a write \
               of its own";
    of(NextStep::FixRequest, 201, why.into())
}

/// `FixRequest` 203: too many keys revoked at once.
pub(crate) fn too_many_keys(keys: usize, most: usize) -> Refused {
    let why = format!(
        "{keys} devices are to be removed at once, and the collections can be made ready for \
         {most}; remove them in several goes"
    );
    of(NextStep::FixRequest, 203, why)
}

/// `RetryLater` 67, as the lists' own: a key is on its way.
pub(crate) fn key_not_here(owner: &Name) -> Refused {
    let why = format!(
        "what is needed to seal this for the readers has not come yet; it comes from a device of \
         {owner} and is asked for, so try again soon"
    );
    of(NextStep::RetryLater, 67, why)
}

/// `RetryLater` 67: what came for `name` isn't by who may certify it. Another may have the one
/// that is.
pub(crate) fn not_genuine(name: &Name) -> Refused {
    let why = format!("{name} isn't by anybody who may certify it, so it isn't kept");
    of(NextStep::RetryLater, 67, why)
}

/// `RetryLater` 65, as the lists' own: the owner's devices name different people.
pub(crate) fn lists_disagree(owner: &Name, own: bool) -> Refused {
    let why = match own {
        true => "your devices disagree about who is in this collection; say in Identity who is, \
                 then try again"
            .into(),
        false => format!(
            "the devices of {owner} disagree about who is in this collection, and {owner} has to \
             decide; try again then"
        ),
    };
    of(NextStep::RetryLater, 65, why)
}

/// `RetryLater` 65 where nobody has to decide anything, as far as this device can tell.
pub(crate) fn lists_not_one_yet(owner: &Name) -> Refused {
    let why = format!(
        "the lists of readers that the devices of {owner} made aren't one yet; try again soon"
    );
    of(NextStep::RetryLater, 65, why)
}

/// `RetryLater` 66, as the lists' own: a key the list was made with was taken back.
pub(crate) fn stale_list(by: &BTreeSet<Name>, owner: &Name) -> Refused {
    let by: Vec<String> = by.iter().map(Name::to_string).collect();
    let why = format!(
        "{} took a key back, and a device of {owner} has to make a new list of readers before \
         anything is sealed; try again once one is on",
        by.join(" and ")
    );
    of(NextStep::RetryLater, 66, why)
}

/// `AskOwner` 194: only the owner says who is in.
pub(crate) fn owner_only() -> Refused {
    let why = "only the owner of a collection lets somebody go from it; ask them";
    of(NextStep::AskOwner, 194, why.into())
}

/// `FixLocal` 199: the person didn't allow it. The same words for a collection that isn't there.
pub(crate) fn not_allowed() -> Refused {
    let why = "you have not allowed this app to do that in this collection, or there is no such \
               collection; allow it in Identity under Apps, then try again";
    Refused {
        reason: ndn_data_client::NOT_ALLOWED,
        why: why.into(),
        retry_after_ms: None,
    }
}

/// `FixLocal` 200: an app stored as much as it may.
pub(crate) fn stored_enough(app: &str, most: u64) -> Refused {
    let may = match most {
        0..1_000 => format!("{most} octets"),
        1_000..1_000_000 => format!("{} KB", most / 1_000),
        1_000_000..1_000_000_000 => format!("{} MB", most / 1_000_000),
        _ => format!("{} GB", most / 1_000_000_000),
    };
    let why = format!(
        "this app has stored the {may} it may; to allow more: ndn-agent allow {app} storage {}GB",
        (most / 1_000_000_000 * 2).max(5)
    );
    of(NextStep::FixLocal, 200, why)
}

/// `FixLocal` 201: what only a program with the person's login may ask.
pub(crate) fn not_from_a_sandbox() -> Refused {
    let why = "only a program that runs with your login may ask for this, and this app runs in a \
               sandbox; do it in Identity";
    of(NextStep::FixLocal, 201, why.into())
}

/// `FixLocal` 196: the disk is too full for what an app would store.
pub(crate) fn disk_full(free: Option<u64>) -> Refused {
    let left = match free {
        Some(free) => format!("the disk has only {} MiB left", free >> 20),
        None => "the disk does not say how much room is left".into(),
    };
    let why = format!("{left}, too little for what this app would store; make room on the disk");
    of(NextStep::FixLocal, 196, why)
}

/// `FixRequest` 200: a root no program may use.
pub(crate) fn kept_root() -> Refused {
    let why = "this root is kept for the list of your collections; draw another one";
    of(NextStep::FixRequest, 200, why.into())
}

/// `RetryLater` 192: the agent doesn't say that an app owns something.
pub(crate) fn right_not_told() -> Refused {
    let why = "your agent did not say in time that this app may use the collection; try again, \
               and restart the agent if this stays so";
    of(NextStep::RetryLater, 192, why.into())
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

/// `RetryLater` 194: a program is connected as often as it may, or too many are.
pub(crate) fn too_many_sessions() -> Refused {
    let why = "too many connections to the program that keeps your collections are open, of this \
               app or of all: close one, then try again";
    of(NextStep::RetryLater, 194, why.into())
}

/// `RetryLater` 194: too many streams in one session.
pub(crate) fn too_many_streams() -> Refused {
    let why = "one session has 64 streams at most: end one of them, then ask again";
    of(NextStep::RetryLater, 194, why.into())
}

/// `FixRequest` 205: live data by the service, for who has channels of its own.
pub(crate) fn own_channels() -> Refused {
    let why = "a program that runs with your login sends and hears live data over channels of its \
               own; open those";
    of(NextStep::FixRequest, 205, why.into())
}

/// `FixRequest` 206: a code of another collection, or none.
pub(crate) fn no_such_code() -> Refused {
    let why = "there is no such code for this collection; take one from its list of codes";
    of(NextStep::FixRequest, 206, why.into())
}

/// `FixRequest` 208: one's own collection is left by nobody.
pub(crate) fn own_collection() -> Refused {
    let why = "this collection is yours, and stays on your devices; you can leave only what \
               somebody else let you into";
    of(NextStep::FixRequest, 208, why.into())
}

/// `RetryLater` 134, as the client's own: a session is closed.
pub(crate) fn closed(e: impl Display) -> Refused {
    let why = format!(
        "the program that keeps your collections closed the connection to this one: {e}; do the \
         same again"
    );
    of(NextStep::RetryLater, 134, why)
}

/// `FixRequest` 196: a version of another collection, or none.
pub(crate) fn not_in_it(v: &Name) -> Refused {
    let why = format!(
        "{v} is no version of something kept in this collection; read what stands there, and ask \
         for one of those"
    );
    of(NextStep::FixRequest, 196, why)
}

/// `FixRequest` 198: a pass of another program, or on a system that doesn't tell whose it is.
pub(crate) fn not_its_pass() -> Refused {
    let why = if crate::peer::TELLS {
        "the agent gave this pass to another program; get one of your own from the agent, and \
         use it from the program that asked for it"
    } else {
        "this system does not tell for sure which program connected, so a pass proves nothing \
         here; ask through the program that keeps the collections, which lets in the apps it \
         knows"
    };
    of(NextStep::FixRequest, 198, why.into())
}

/// `FixRequest` 199: too many collections in one session.
pub(crate) fn too_many_open() -> Refused {
    let why = "one session is told of 256 collections at most, and so many are in use; let go of \
               one, then ask again";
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

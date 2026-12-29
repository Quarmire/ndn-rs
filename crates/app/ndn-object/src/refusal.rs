//! The reasons this crate refuses with (`docs/specs/object.md`, Reasons). Each says why and
//! what to do; the class says the next step.

use ndn_packet::Name;
use ndn_refusal::{NextStep, Reason, Refused};

fn refused(class: NextStep, n: u8, why: String) -> Refused {
    Refused {
        reason: Reason::new(class, n),
        why,
        retry_after_ms: None,
    }
}

/// `FixRequest` 1: not a Data, or an application Nack.
pub(crate) fn not_data(why: &str) -> Refused {
    refused(
        NextStep::FixRequest,
        1,
        format!("{why}; only a signed Data packet (not a Nack) is stored or served"),
    )
}

/// `FixRequest` 2: a name under `/localhost`, or one under `/localhop` asked
/// of the network.
pub(crate) fn localhost(name: &Name) -> Refused {
    refused(
        NextStep::FixRequest,
        2,
        format!(
            "{name} is under /localhost or /localhop, whose names are this host's own (this \
             store keeps its records there); use a name outside them"
        ),
    )
}

/// `FixRequest` 3: `BadDigest`.
pub(crate) fn bad_digest(name: &Name) -> Refused {
    refused(
        NextStep::FixRequest,
        3,
        format!(
            "{name}: its VersionDigest is not the SHA-256 of its object prefix and Content, so \
             the packet was altered or misnamed; fetch the version again from another holder"
        ),
    )
}

/// `FixRequest` 4: `BadKind`.
pub(crate) fn bad_kind(kw: &[u8], kind: u64) -> Refused {
    refused(
        NextStep::FixRequest,
        4,
        format!(
            "the name's keyword `{}` disagrees with O_KIND {kind} (obj takes kinds 16 and up, \
             pol 1, acl 2, key 3, cap 4); refuse the version",
            String::from_utf8_lossy(kw)
        ),
    )
}

/// `FixRequest` 5: a version's Name too long to announce.
pub(crate) fn name_too_long(is: usize, max: usize) -> Refused {
    refused(
        NextStep::FixRequest,
        5,
        format!(
            "the version's Name would be {is} octets, over the {max} that a notice can tell of; \
             shorten the readable components of the object's id"
        ),
    )
}

/// `FixRequest` 5: a version that its path makes longer than one packet.
pub(crate) fn path_too_long(is: usize, max: usize) -> Refused {
    refused(
        NextStep::FixRequest,
        5,
        format!(
            "with its path the version has {is} octets, over the {max} of one packet; name fewer \
             parents, or a shorter path"
        ),
    )
}

/// `FixRequest` 5: malformed `OBJECT`, version Name or piece.
pub(crate) fn malformed(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::FixRequest,
        5,
        format!("{why}; the packet is not a well-formed object version, refuse it"),
    )
}

/// `FixRequest` 6: a readable or unknown-origin id on a sealed version.
pub(crate) fn sealed_id(why: &str) -> Refused {
    refused(
        NextStep::FixRequest,
        6,
        format!(
            "{why}; a sealed version is named by an opaque random root only, drawn by `put` for \
             a new object and kept by its continuations"
        ),
    )
}

/// `FixRequest` 7: over the bounds of one `put_many` or one value.
pub(crate) fn too_big(why: String) -> Refused {
    refused(
        NextStep::FixRequest,
        7,
        format!("{why}; split the work into smaller batches or smaller values"),
    )
}

/// `Upgrade` 1: an unknown critical field or a reserved kind.
pub(crate) fn upgrade(why: String) -> Refused {
    refused(
        NextStep::Upgrade,
        1,
        format!("{why}: the writer is newer than this software"),
    )
}

/// `RetryLater` 1: `Forgotten`, naming the nodes that said they hold it.
pub(crate) fn forgotten(name: &Name, holders: &[Name]) -> Refused {
    let mut why = format!("{name} was forgotten here; fetch it again from another holder");
    if !holders.is_empty() {
        why.push_str(" (held by");
        for h in holders {
            why.push_str(&format!(" {h}"));
        }
        why.push(')');
    }
    refused(NextStep::RetryLater, 1, why)
}

/// `RetryLater` 2: nobody answered, or a Nack said nobody there will.
pub(crate) fn timed_out(name: &Name) -> Refused {
    refused(
        NextStep::RetryLater,
        2,
        format!(
            "nobody answered for {name} (the network has no way to it now, or the wait ended); \
             try again later, or ask another device that holds it"
        ),
    )
}

/// `RetryLater` 3: a value not whole, offline.
pub(crate) fn incomplete(missing: &Name) -> Refused {
    refused(
        NextStep::RetryLater,
        3,
        format!("{missing} is not held, so the value is not whole; try again with a network"),
    )
}

/// `RetryLater` 4: a value in clear for a collection whose name says that it is for few.
pub(crate) fn in_clear(pid: &Name) -> Refused {
    refused(
        NextStep::RetryLater,
        4,
        format!(
            "what is kept under {pid} is for few, and this value isn't sealed; its list of \
             readers comes after its first rules, so wait until it is here, then seal the value \
             for it"
        ),
    )
}

/// `FixLocal` 1: a record unreadable, a failed (sticky) sync, a failed random source.
pub(crate) fn local(why: impl std::fmt::Display) -> Refused {
    refused(NextStep::FixLocal, 1, why.to_string())
}

/// `FixLocal` 1 for the record at `key`.
pub(crate) fn corrupt(key: &Name, what: &str) -> Refused {
    local(format_args!(
        "the store holds a {what} at {key} that cannot be read (damaged, or written by another \
         version); restore the store from a copy"
    ))
}

/// `FixLocal` 2: a stored piece damaged, no network.
pub(crate) fn damaged(name: &Name) -> Refused {
    refused(
        NextStep::FixLocal,
        2,
        format!(
            "the stored piece {name} is damaged; read the value again with a network to replace it"
        ),
    )
}

/// `FixLocal` 3: a second writer on one store.
pub(crate) fn second_writer() -> Refused {
    refused(
        NextStep::FixLocal,
        3,
        "this store already has a writer for this key in this process; use that Objects".into(),
    )
}

// -- The writer ledger (SHAPES-DATA-CORE §13.3: 32–63 in each class) ------------------------

/// `FixRequest` 32: a draft whose stream is not its claim's.
pub(crate) fn not_claimed(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::FixRequest,
        32,
        format!(
            "{why}; claim the stream of this key and this policy's pid, and put the draft with \
             that claim"
        ),
    )
}

/// `FixRequest` 33: a reservation of `n` outside 1 to 64.
pub(crate) fn bad_count(n: u8) -> Refused {
    refused(
        NextStep::FixRequest,
        33,
        format!("a reservation of {n} positions is outside 1 to 64; reserve 1 to 64"),
    )
}

/// `FixRequest` 35: a version `signed` cannot record.
pub(crate) fn not_recordable(name: &Name, why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::FixRequest,
        35,
        format!(
            "{name} {why}; sign only at a reserved position above the stream's last, with WPREV \
             = the reservation's, under the claim's key"
        ),
    )
}

/// `RetryLater` 34: every lane of a (key, pid) is live.
pub(crate) fn lanes_full() -> Refused {
    refused(
        NextStep::RetryLater,
        34,
        "every lane of this key and pid is claimed; retry once a writer releases one".into(),
    )
}

/// `RetryLater` 35: an instance's 16 live claims all hold open reservations.
pub(crate) fn claims_full() -> Refused {
    refused(
        NextStep::RetryLater,
        35,
        "this instance holds 16 live claims, each with an open reservation; sign or release \
         one, then claim again"
            .into(),
    )
}

/// `RetryLater` 36: a claim's 4 open reservations.
pub(crate) fn reservations_full() -> Refused {
    refused(
        NextStep::RetryLater,
        36,
        "this claim has 4 open reservations; sign them (or release the claim) and reserve again"
            .into(),
    )
}

/// `FixLocal` 32: a claim that lapsed (another epoch or instance).
pub(crate) fn lapsed() -> Refused {
    refused(
        NextStep::FixLocal,
        32,
        "the claim lapsed (released, revoked, or taken at a later epoch); claim again".into(),
    )
}

/// `FixLocal` 33: a stream at 2^63.
pub(crate) fn exhausted() -> Refused {
    refused(
        NextStep::FixLocal,
        33,
        "the stream is exhausted at 2^63; claim a new lane".into(),
    )
}

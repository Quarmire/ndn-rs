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

/// `FixRequest` 2: a name under `/localhost`.
pub(crate) fn localhost(name: &Name) -> Refused {
    refused(
        NextStep::FixRequest,
        2,
        format!(
            "{name} is under /localhost, which holds this store's own records; use a name outside it"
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

/// `RetryLater` 1: `Forgotten`.
pub(crate) fn forgotten(name: &Name) -> Refused {
    refused(
        NextStep::RetryLater,
        1,
        format!("{name} was forgotten here; fetch it again from another holder"),
    )
}

/// `RetryLater` 2: nobody answered.
pub(crate) fn timed_out(name: &Name) -> Refused {
    refused(
        NextStep::RetryLater,
        2,
        format!("nobody answered for {name} within the Interest lifetime"),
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

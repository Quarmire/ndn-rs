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

/// `FixRequest` 71: RK6's readmission would not fit one trust-context version.
pub(crate) fn too_many_readmits(count: usize, octets: usize, max: usize) -> Refused {
    refused(
        NextStep::FixRequest,
        71,
        format!(
            "too many policy and list versions signed by the lost key to keep before pin 9: \
             the revocation cut would list {count} full Names ({octets} octets, at most {max} \
             fit one context version); nothing was signed. Sign the revocation with RK3's \
             checkpoints alone (the lost key's earlier versions then reach only devices that \
             hold them already), or wait for pin 9's stream cuts, which keep them by tip"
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

/// `RetryLater` 65: the in-force heads name different lists. `own`: this device is one of the
/// owner's, whose person can settle it.
pub(crate) fn lists_disagree(why: impl std::fmt::Display, own: bool) -> Refused {
    let what = if own {
        "your devices changed the list in different ways; merge them with change_list (readers \
         says who is in everywhere, and who only here or there)"
    } else {
        "the owner's devices disagree on the list; wait for their merge"
    };
    refused(NextStep::RetryLater, 65, format!("{why}; {what}"))
}

/// `FixRequest` 66: a reader of a collection without a list.
pub(crate) fn no_readers_here(pid: &ndn_packet::Name) -> Refused {
    refused(
        NextStep::FixRequest,
        66,
        format!(
            "the policy {pid} has no access list: anyone may read, and nobody can be let in to \
             read only; let them in as a writer, or give the collection a list first"
        ),
    )
}

/// `FixRequest` 66: a list for a collection whose id doesn't say that it is for few.
pub(crate) fn for_everybody(pid: &ndn_packet::Name) -> Refused {
    refused(
        NextStep::FixRequest,
        66,
        format!(
            "anyone can read what is in {pid}, and it stays so: its name doesn't end in \
             \"private\" or \"shared\" behind its root; make another collection with such a name \
             for what only some may read"
        ),
    )
}

/// `RetryLater` 67: the first rules of a collection for few are here, its list isn't yet.
pub(crate) fn no_list_yet(pid: &ndn_packet::Name) -> Refused {
    refused(
        NextStep::RetryLater,
        67,
        format!(
            "{pid} is for few, and its list of readers is not here yet; let nobody in or go \
             before it is, then try again"
        ),
    )
}

/// `RetryLater` 67: the list version `a` is not readable here (yet).
pub(crate) fn not_opened(a: &ndn_packet::Name, why: &str) -> Refused {
    refused(
        NextStep::RetryLater,
        67,
        format!(
            "the list {a} does not open here ({why}), so nobody can tell whom each side added and \
             dropped; fetch it and its key packets, or do this on a device that reads it"
        ),
    )
}

/// `RetryLater` 67: no key to wrap a list's key to.
pub(crate) fn no_key_yet(person: &ndn_packet::Name, why: &str) -> Refused {
    refused(
        NextStep::RetryLater,
        67,
        format!(
            "{person}'s encryption key can't be used ({why}), so they would be let in and read \
             nothing; fetch their current trust context and key certificate, then try again"
        ),
    )
}

/// `RetryLater` 68: a head that removes `person` may not be merged yet, and beside it nothing
/// lifts what it says.
pub(crate) fn removal_not_mergeable(person: &ndn_packet::Name, pid: &ndn_packet::Name) -> Refused {
    refused(
        NextStep::RetryLater,
        68,
        format!(
            "a version of the policy {pid} that let {person} go may not be merged yet, as it \
             arrived after the owner's trust context was last fetched; fetch it fresh, tell \
             Policy::refreshed, then try again"
        ),
    )
}

/// `RetryLater` 68: `person` was let go while the list that names them was being made.
pub(crate) fn let_go_meanwhile(person: &ndn_packet::Name, pid: &ndn_packet::Name) -> Refused {
    refused(
        NextStep::RetryLater,
        68,
        format!(
            "{person} was let go from {pid} while the new list was being made, so no policy \
             version names it; look at who is let go now, then try again"
        ),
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

/// `FixLocal` 64: a failure of this device (the random source, its own store, its own
/// context missing).
pub(crate) fn local(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::FixLocal,
        64,
        format!("{why}; repair this device's platform or store and try again"),
    )
}

/// `RetryLater` 68: no in-force head of the policy may be merged yet (each was admitted after
/// the last fresh fetch of the owner's trust context began, A2's gate).
pub(crate) fn refresh_first(pid: &ndn_packet::Name) -> Refused {
    refused(
        NextStep::RetryLater,
        68,
        format!(
            "no version of the policy {pid} may be merged yet: each arrived after the owner's \
             trust context was last fetched; fetch it fresh, tell Policy::refreshed, then try again"
        ),
    )
}

/// `RetryLater` 69: a removal would leave out versions of the person that may count.
pub(crate) fn left_out(person: &ndn_packet::Name, names: &[&ndn_packet::Name]) -> Refused {
    let shown: Vec<String> = names.iter().take(4).map(ToString::to_string).collect();
    refused(
        NextStep::RetryLater,
        69,
        format!(
            "{} versions {person} may have written are not judged or not held yet, and removing \
             them now would lose those for everyone ({}{}); fetch what is missing and try again, \
             or give let_go the names Policy::removal_cut lists to leave them out",
            names.len(),
            shown.join(", "),
            if names.len() > 4 { ", …" } else { "" },
        ),
    )
}

/// `RetryLater` 70: a call that gives a key while the policy is on hold.
pub(crate) fn on_hold(pid: &ndn_packet::Name) -> Refused {
    refused(
        NextStep::RetryLater,
        70,
        format!(
            "the policy {pid} is on hold until the versions a revocation lists are here, and until \
             then nobody can tell whom the revoked device had let go; fetch what Policy::wanted \
             names, then try again"
        ),
    )
}

/// `RetryLater` 67: something this call needs is not held here yet (a reader's context or
/// key certificate, the policy); names what to fetch.
pub(crate) fn not_held(want: &[ndn_packet::Name]) -> Refused {
    let names: Vec<String> = want.iter().map(ToString::to_string).collect();
    refused(
        NextStep::RetryLater,
        67,
        format!(
            "{} not held here yet; fetch it, then call wrap_pending (or try again)",
            names.join(", ")
        ),
    )
}

/// `RetryLater` 67: `name`, just signed, waits for `want`, which proves this device's own key.
pub(crate) fn held_back(name: &ndn_packet::Name, want: &[ndn_packet::Name]) -> Refused {
    let names: Vec<String> = want.iter().map(ToString::to_string).collect();
    refused(
        NextStep::RetryLater,
        67,
        format!(
            "{name} is signed and kept, and doesn't count here yet: this device's own key can't be \
             proven; fetch {}, and don't sign it again",
            if names.is_empty() {
                "its certificate and its person's trust context".to_owned()
            } else {
                names.join(", ")
            }
        ),
    )
}

/// `RetryLater` 67: `person`'s context was not refreshed within [`crate::REFRESH`], so
/// `wrap_pending` wraps nothing to them (L3, "refreshed first"); names what to fetch.
pub(crate) fn not_refreshed(person: &ndn_packet::Name) -> Refused {
    let names: Vec<String> = crate::keys::context_want(person)
        .iter()
        .map(ToString::to_string)
        .collect();
    refused(
        NextStep::RetryLater,
        67,
        format!(
            "{person}'s context was not refreshed recently; take Policy::fetching, fetch {} with \
             MustBeFresh, give Access::refreshed the version it answered, then call \
             wrap_pending",
            names.join(", ")
        ),
    )
}

/// Why somebody isn't in a new list whom only some of the lists before it had let in.
pub const LEFT_OUT: Reason = Reason::new(NextStep::AskOwner, 67);

/// [`LEFT_OUT`]: a reader only some of the merged lists carry; the person confirms them
/// by listing them in the next `change_list` (L5, RK5).
pub(crate) fn confirm(person: &ndn_packet::Name) -> Refused {
    refused(
        LEFT_OUT.next(),
        LEFT_OUT.n(),
        format!(
            "confirm: {person} was added by only some of the merged lists, so it is not \
             listed; list it in change_list to add it"
        ),
    )
}

/// `AskOwner` 69: a reader a removal in force names.
pub(crate) fn was_let_go(person: &ndn_packet::Name) -> Refused {
    refused(
        NextStep::AskOwner,
        69,
        format!(
            "{person} was let go from this collection, so no list gives them a key; to let them \
             back, lift the removal first (readmit them in the policy), then list them"
        ),
    )
}

/// `RetryLater` 2 (`enc-grant-missing`, ndn-security's reason): this device does not hold its
/// person's current key.
pub(crate) fn grant_missing(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::RetryLater,
        2,
        format!(
            "enc-grant-missing: {why}; the root device grants the person's current key at its \
             next catch-up, then try again"
        ),
    )
}

/// `UseOtherDevice` 1: a list version only another device of the person can open (L4).
pub(crate) fn other_device(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::UseOtherDevice,
        1,
        format!("{why}; do this on a device that holds the key it is wrapped to"),
    )
}

/// `AskOwner` 68: a listed reader whose recorded key Name is empty or no longer their
/// current key; `wrap_pending` never wraps to another key (L3).
pub(crate) fn confirm_key(
    person: &ndn_packet::Name,
    recorded: &ndn_packet::Name,
    current: &ndn_packet::Name,
) -> Refused {
    refused(
        NextStep::AskOwner,
        68,
        format!(
            "{person}'s packet is recorded for the key {recorded:?} but their current key is \
             {current}; call change_list to list them again"
        ),
    )
}

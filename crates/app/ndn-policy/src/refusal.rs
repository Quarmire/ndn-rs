//! The reasons this crate refuses with (`docs/specs/policy.md`, Reasons; next-step.md §6,
//! numbers 32–63 of each class). Each says why and what to do.

use ndn_packet::Name;
use ndn_refusal::{NextStep, Reason, Refused};

pub(crate) fn refused(class: NextStep, n: u8, why: String) -> Refused {
    Refused {
        reason: Reason::new(class, n),
        why,
        retry_after_ms: None,
    }
}

/// `FixRequest` 34: a version drops a writer without a removal, or a parent's entry.
pub(crate) fn dropped(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::FixRequest,
        34,
        format!(
            "{why}; a policy version carries every removal entry and readmit of its parents \
             byte-identical and removes a writer only with a P_REMOVE entry: restore it"
        ),
    )
}

/// `FixRequest` 36: a malformed `POLICY` or `CUT`, or a bound broken.
pub(crate) fn malformed(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::FixRequest,
        36,
        format!("{why}; the POLICY is not well-formed or breaks a bound (policy.md, Wire): fix it"),
    )
}

/// `FixRequest` 37: the signature does not verify.
pub(crate) fn bad_signature(name: &Name, why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::FixRequest,
        37,
        format!("{name}: the signature does not verify ({why}); drop the copy and fetch another"),
    )
}

/// `FixRequest` 38: a key writes outside its own namespace.
pub(crate) fn not_own(name: &Name, person: &Name) -> Refused {
    refused(
        NextStep::FixRequest,
        38,
        format!(
            "{name} is signed by a key of {person}, who writes only under its own namespace; \
             refuse the version"
        ),
    )
}

/// `FixRequest` 39: `WPREV` is not a lower position of the same stream.
pub(crate) fn bad_chain(name: &Name) -> Refused {
    refused(
        NextStep::FixRequest,
        39,
        format!(
            "{name}: its WPREV is not a lower position of its own stream; a WPREV names the \
             previous version of the same key, policy and lane: refuse the version"
        ),
    )
}

/// `FixRequest` 41: a `P_READMIT` names no entry of its version.
pub(crate) fn readmit_unnamed(person: &Name) -> Refused {
    refused(
        NextStep::FixRequest,
        41,
        format!(
            "the P_READMIT of {person} names no P_REMOVE entry (person, rid) of its own \
             version; carry the entry it lifts"
        ),
    )
}

/// `FixRequest` 42: a `removal_cut` bound that cannot be used.
pub(crate) fn bad_bound(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::FixRequest,
        42,
        format!("{why}; give a bound by stream positions (upto) instead"),
    )
}

/// `FixRequest` 43: a `pol`, `acl`, `key` or `cap` version, or a device's address, not signed by
/// the owner.
pub(crate) fn not_owner(name: &Name) -> Refused {
    refused(
        NextStep::FixRequest,
        43,
        format!(
            "{name} is a pol, acl, key or cap version, or a device's address, not signed by a \
             device of the policy's owner; only the owner signs those: refuse it"
        ),
    )
}

/// `FixRequest` 46: the signer digest in `O_WSEQ` is not the verifying key's.
pub(crate) fn wrong_signer(name: &Name, why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::FixRequest,
        46,
        format!(
            "{name}: {why}; a version names the Ed25519 key that signs it in O_WSEQ: refuse \
             the copy"
        ),
    )
}

/// `FixRequest` 47: `ratify` with more than 16 keys, or with its own key among them.
pub(crate) fn too_many_keys(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::FixRequest,
        47,
        format!(
            "{why}; ratify takes at most the 16 keys one checkpoint names, signed by a key \
             outside them: revoke more in several runs, each published before the next"
        ),
    )
}

/// `FixRequest` 47: `ratify` with a key this device has not marked (build note 8).
pub(crate) fn unmarked_key(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::FixRequest,
        47,
        format!(
            "{why}; the revoke flow marks every key of the revocation before ratify: mark it \
             (Validator::suspect), then ratify again"
        ),
    )
}

/// `Upgrade` 32: an unknown critical field or role.
pub(crate) fn upgrade(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::Upgrade,
        32,
        format!("{why}; upgrade ndn-policy to read it"),
    )
}

/// `RetryLater` 32: the policy is at its storage cap.
pub(crate) fn at_cap(name: &Name) -> Refused {
    refused(
        NextStep::RetryLater,
        32,
        format!(
            "{name}: its policy holds the most pol envelopes of unrevoked keys; try again \
             after the owner revokes a key, or start a new policy"
        ),
    )
}

/// `RetryLater` 33: the proof fetch budget is spent.
pub(crate) fn budget_spent(name: &Name) -> Refused {
    refused(
        NextStep::RetryLater,
        33,
        format!(
            "proving {name} needed more than 256 unheld links on one path; judge again when a \
             link on its path arrives"
        ),
    )
}

/// `RetryLater` 37: a packet's signer cannot be proven with what is held; fetch `want`.
pub(crate) fn packet_unproven(want: &[Name]) -> Refused {
    let names: Vec<String> = want.iter().map(ToString::to_string).collect();
    refused(
        NextStep::RetryLater,
        37,
        format!(
            "the packet's signer cannot be proven yet; fetch {} and ask again",
            names.join(", ")
        ),
    )
}

/// `RetryLater` 38: `p` has heads and none may be merged yet (A2's gate).
pub(crate) fn refresh_first(pid: &Name) -> Refused {
    refused(
        NextStep::RetryLater,
        38,
        format!(
            "no version of the policy {pid} may be merged yet, and a change that names none would \
             drop what they say; fetch the owner's trust context fresh, tell Policy::refreshed, \
             then change it again"
        ),
    )
}

/// `RetryLater` 39: a removal's cut asked for while the policy is on hold.
pub(crate) fn cut_on_hold(pid: &Name) -> Refused {
    refused(
        NextStep::RetryLater,
        39,
        format!(
            "the policy {pid} is on hold until the versions a revocation lists are here, and a \
             cut made now would keep nothing the person wrote; fetch what Policy::wanted names, \
             then remove them again"
        ),
    )
}

/// `FixLocal` 34: a revocation source cannot read.
pub(crate) fn source_unreadable(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::FixLocal,
        34,
        format!("a revocation source cannot read ({why}); repair it, then judge again"),
    )
}

/// `FixLocal` 1: a local record cannot be read, or a local operation failed.
pub(crate) fn local(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::FixLocal,
        1,
        format!("{why}; repair the local store and reopen"),
    )
}

/// `AskOwner` 33: the key is not of `W`'s context.
pub(crate) fn foreign_key(name: &Name, why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::AskOwner,
        33,
        format!(
            "{name}: its key is not certified under the trust context governing its writer \
             ({why}); ask the owner for the current context"
        ),
    )
}

/// `AskOwner` 34: the schema refuses the key for the Name (`SchemaRefused`).
pub(crate) fn schema_refused(name: &Name, why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::AskOwner,
        34,
        format!(
            "{name}: the schema does not permit its key for this Name ({why}); ask the owner \
             to give the key a role that may write it"
        ),
    )
}

/// `AskOwner` 34: a key whose person's trust context lets it write nothing of that person's.
pub(crate) fn no_writing_device(key: &Name) -> Refused {
    refused(
        NextStep::AskOwner,
        34,
        format!(
            "{key} is no admin or member device of its person here; ask its person to enrol the \
             device as one, or for the current trust context"
        ),
    )
}

/// `AskOwner` 38: a key its person revoked.
pub(crate) fn key_revoked(key: &Name) -> Refused {
    refused(
        NextStep::AskOwner,
        38,
        format!(
            "{key} is revoked by its person's trust context; ask its person to enrol the device \
             with a new key"
        ),
    )
}

/// `AskOwner` 38: a key this device marks as suspected.
pub(crate) fn key_suspected(key: &Name) -> Refused {
    refused(
        NextStep::AskOwner,
        38,
        format!(
            "{key} is marked as suspected on this device; ask its person whether it is safe, then \
             unmark it, or wait for the device's new key"
        ),
    )
}

/// `AskOwner` 38: a key certified under one its person revoked.
pub(crate) fn issuer_revoked(key: &Name, issuer: &Name) -> Refused {
    refused(
        NextStep::AskOwner,
        38,
        format!(
            "{key} is certified under {issuer}, which its person's trust context revokes; ask its \
             person to certify the device again"
        ),
    )
}

/// `AskOwner` 38: a key with no certificate valid now, its own or an issuer's.
pub(crate) fn certificate_ended(key: &Name, cert: &Name) -> Refused {
    refused(
        NextStep::AskOwner,
        38,
        format!(
            "the certificate {cert}, on which {key} rests, is not valid now; ask its person to \
             renew it, and fetch the new one"
        ),
    )
}

/// `RetryLater` 37: `missing`'s certificate is not held, so nobody can tell whether `key` may
/// act.
pub(crate) fn chain_unproven(key: &Name, missing: &Name) -> Refused {
    refused(
        NextStep::RetryLater,
        37,
        format!(
            "no certificate of {missing} is held here, so it can't be told whether {key} may act; \
             fetch it and ask again"
        ),
    )
}

/// `RetryLater` 37: `name`, just signed, waits for what proves this device's own key.
pub(crate) fn held_back(name: &Name) -> Refused {
    refused(
        NextStep::RetryLater,
        37,
        format!(
            "{name} is signed and kept, and not in force here yet: this device's own certificate or \
             its person's trust context is missing; fetch it, and don't sign it again"
        ),
    )
}

/// `AskOwner` 35: the named policy version is not in force.
pub(crate) fn not_in_force(name: &Name, pv: &Name) -> Refused {
    refused(
        NextStep::AskOwner,
        35,
        format!(
            "{name} names the policy version {pv}, which is not in force; ask the owner for a \
             version in force"
        ),
    )
}

/// `AskOwner` 36: the oid is outside the policy's scope.
pub(crate) fn out_of_scope(name: &Name) -> Refused {
    refused(
        NextStep::AskOwner,
        36,
        format!("{name} is outside the scope of its policy; ask the owner to widen it"),
    )
}

/// `AskOwner` 37: not a writer (`NotWriter`).
pub(crate) fn not_writer(name: &Name, w: &Name) -> Refused {
    refused(
        NextStep::AskOwner,
        37,
        format!("{name}: {w} is not a writer of its policy; ask the owner to add them"),
    )
}

/// `AskOwner` 38: the key is revoked and the position outside its cut (`Revoked`).
pub(crate) fn revoked(name: &Name) -> Refused {
    refused(
        NextStep::AskOwner,
        38,
        format!(
            "{name} is signed by a revoked key, outside what its revocation keeps; ask the \
             owner whether it was theirs"
        ),
    )
}

/// `AskOwner` 39: the writer is removed and the position outside the cut (`Removed`).
pub(crate) fn removed(name: &Name) -> Refused {
    refused(
        NextStep::AskOwner,
        39,
        format!(
            "{name}: its writer is removed from the policy and the version is outside the \
             removal's cut; ask the owner to readmit them"
        ),
    )
}

/// `AskOwner` 40: sealed under a list the reference set does not name (`OldList`, J1).
pub(crate) fn old_list(name: &Name, acl: &Name) -> Refused {
    refused(
        NextStep::AskOwner,
        40,
        format!(
            "{name} is sealed under {acl}, a list the policy no longer names; seal again under \
             the current list"
        ),
    )
}

/// `AskOwner` 41: sealed under a policy with no list (J1).
pub(crate) fn no_list(name: &Name) -> Refused {
    refused(
        NextStep::AskOwner,
        41,
        format!(
            "{name} is sealed, but its policy has no access list, so nothing under it is \
             sealed; ask the owner to create the list, or write the value plain"
        ),
    )
}

/// `AskOwner` 42: a plain value under a policy version with a list (J1, Q14).
pub(crate) fn plain_under_list(name: &Name) -> Refused {
    refused(
        NextStep::AskOwner,
        42,
        format!("{name}: this collection is sealed; seal the value"),
    )
}

/// `FixRequest` 48: `ACL_REF` is not a list version of the policy's owner (J1).
pub(crate) fn not_owners_list(name: &Name, acl: &Name) -> Refused {
    refused(
        NextStep::FixRequest,
        48,
        format!(
            "{name} is sealed under {acl}, which is not a list version /<O>/32=acl/<lid>/162=<vd> \
             of its policy's owner; refuse the version"
        ),
    )
}

/// `FixRequest` 49: a merge of heads naming different lists without a list version that
/// supersedes them (P1).
pub(crate) fn lists_differ(why: impl std::fmt::Display) -> Refused {
    refused(
        NextStep::FixRequest,
        49,
        format!(
            "{why}: the heads name different lists; call change_list, which makes a list \
             version superseding every one, and name it as P_ACL"
        ),
    )
}

/// Whether `e` only reflects this device's lagging context (`AskOwner` 33 or 34): such a
/// copy waits in the pending set (AuthReview18 M1).
pub(crate) fn lagging(e: &Refused) -> bool {
    e.reason == Reason::new(NextStep::AskOwner, 33)
        || e.reason == Reason::new(NextStep::AskOwner, 34)
}

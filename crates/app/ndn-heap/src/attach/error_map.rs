//! Errors across the link (`SHAPES-ATTACH.md` §4.7, §7.5): a [`HeapError`], [`EmitError`],
//! [`ServeError`], [`QueryError`] or [`ProofError`] crosses as a `REFUSED`, and the attached side
//! **rebuilds the variant**, so a caller that matches the errors exhaustively sees what a held
//! `Heap` gives.
//!
//! `REFUSED { H_REQ, H_REASON, A_NEXT, H_TEXT?, H_RETRY?, A_DETAIL? }`:
//!
//! * `H_REASON` is one registry: **1-15 [`HeapError`]** (1 `Unavailable` ... 10 `Local`, 11
//!   `HalfHandedOver`, 12 `Introduction`),
//!   **16-31 [`EmitError`]**, **32-47 [`ServeError`]**, **48-63 [`QueryError`]** (48 to 61, in
//!   declared order), **64-79 [`ProofError`]**, and **128 and up the attach layer's own**
//!   ([`AttachReason`], 128 to 144; a checkpoint refusal, [`CkptReason`], and the end of a
//!   delegated channel or a local read, [`EndReason`], take their subsets of it and the latter
//!   adds **160 to 167**). A number this version does not know is [`Failure::Unknown`] and keeps
//!   its words and next step.
//! * `A_NEXT` is the variant's [`NextStep`] by position; `H_TEXT` is the error's display, so a
//!   log of the wire reads in words; `A_DETAIL` carries the typed fields the variant needs to be
//!   rebuilt (`name`, `space`, `limit`, `size`, `max`, `what`, `retry_after_ms`, the
//!   [`Refusal`]'s number and fields, and the variant's free text as `H_TEXT`).
//!
//! **What the rebuilt error is not.** The acceptance test is: for every variant `e`,
//! `decode(encode(e)).to_string() == e.to_string()`, `.next() == e.next()` and the typed fields
//! are equal, with these stated exceptions, each tested:
//!
//! 1. [`QueryError::NoSession`] holds a [`ChanError`], which is rebuilt from its text and next
//!    step as [`ChanError::Holder`].
//! 2. The `&'static str` of `EmitError::{TooLarge, NoStream}` and `QueryError::TooLarge` cross
//!    as text and are interned through [`WHATS`]. A `what` this version does not hold becomes
//!    `EmitError::FixRequest { why: <the words> }`; a `QueryError::TooLarge` has no variant for
//!    words and keeps its limit with [`WHAT_UNKNOWN`].
//! 3. A text over [`TEXT_MAX`] octets is cut at a character boundary, a
//!    name over [`NAME_MAX`] at a whole component, and a
//!    `Congested` delay is carried in whole milliseconds (rounded up).

use std::time::Duration;

use ndn_foundation_types::Name;
use ndn_tlv::writer::tlv_size;

use super::wire::{Detail, NAME_MAX, NoticeBody, PATH_MAX, Refused, TEXT_MAX, Verdict, WireError};
use crate::chan::error::ChanError;
use crate::error::{Access, IntroRefused, NextStep};
use crate::{
    Cut, EmitError, EntryId, GetNotice, HeapError, ProofError, QueryError, Refusal, ServeError,
    Timestamp,
};

// -- The interned strings ----------------------------------------------------------------------

/// Every `&'static str` that `EmitError::TooLarge`, `EmitError::NoStream` and
/// `QueryError::TooLarge` carry as `what`, so that it crosses as text and comes out as itself.
/// A test reads the crate's sources and fails when one is missing here: add it when you add the
/// error.
pub const WHATS: [&str; 19] = [
    // EmitError::TooLarge
    "live author slots of this space and mode (AuthorsFull: close one, or write another mode)",
    "channels of this device",
    "channels of the apps of this device",
    "channels of one app",
    "name",
    "names in one channel",
    "stand lifetime in seconds",
    "message",
    "message that fits no datagram on a path with no stream",
    "message that fits no frame of the stream",
    "standing names in one channel",
    "standing octets in one channel",
    // EmitError::NoStream
    "Reliable",
    "Window",
    "a standing value",
    // QueryError::TooLarge
    "the query frame is over what the connection to the forwarder carries; ask a shorter path or \
     send less",
    "the proof to keep (the signed query and the signed answer, 16 KiB each at most); ask without \
     Ask::proof",
    "the server's answer does not fit its limit",
    "the server's answer does not fit what the channel path carries",
];

/// What a `QueryError::TooLarge` says when its `what` is not in [`WHATS`]: the holder is newer
/// than this reader and the limit it names is a limit this version has no name for.
pub const WHAT_UNKNOWN: &str =
    "something this version has no name for (the holder runs a newer ndn-heap)";

/// The interned string equal to `text`.
fn intern(text: &str) -> Option<&'static str> {
    WHATS.iter().copied().find(|w| *w == text)
}

// -- The attach layer's own reasons ------------------------------------------------------------

/// The reasons of the attach layer (`H_REASON` 128 and up): a refusal that is not an error of
/// the `Heap` API but of the link, the grant or the channels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum AttachReason {
    /// No `HELLO` was accepted on this link: attach first.
    NotAttached = 128,
    /// The grant does not allow it: `NotAllowed`'s attach form.
    NotGranted = 129,
    /// The eight author slots of (space, mode) are taken.
    AuthorsFull = 130,
    /// A channel open was refused (mode `Ask`).
    OpenRefused = 131,
    /// An attach limit was reached.
    TooMany = 132,
    /// The holder is busy: retry after `H_RETRY`.
    Busy = 133,
    /// A checkpoint for a channel not issued to this connection.
    NotYours = 134,
    /// A record was malformed.
    Malformed = 135,
    /// A checkpoint under a stale key epoch.
    EpochStale = 136,
    /// A checkpoint range below the last signed one.
    Rewind = 137,
    /// A checkpoint span over the limit.
    SpanTooBig = 138,
    /// A checkpoint of a witnessed channel without its list.
    ListRequired = 139,
    /// A checkpoint whose list differs from what the holder read.
    ListDiffers = 140,
    /// A rate ceiling was passed.
    Rate = 141,
    /// The protocol version is not one the holder speaks.
    BadVersion = 142,
    /// The holder is leaving.
    Closing = 143,
    /// The person withdrew the app's access.
    GrantWithdrawn = 144,
}

impl AttachReason {
    /// Every reason, in number order.
    pub const ALL: [AttachReason; 17] = [
        AttachReason::NotAttached,
        AttachReason::NotGranted,
        AttachReason::AuthorsFull,
        AttachReason::OpenRefused,
        AttachReason::TooMany,
        AttachReason::Busy,
        AttachReason::NotYours,
        AttachReason::Malformed,
        AttachReason::EpochStale,
        AttachReason::Rewind,
        AttachReason::SpanTooBig,
        AttachReason::ListRequired,
        AttachReason::ListDiffers,
        AttachReason::Rate,
        AttachReason::BadVersion,
        AttachReason::Closing,
        AttachReason::GrantWithdrawn,
    ];

    /// The `H_REASON` number.
    pub fn number(self) -> u16 {
        self as u16
    }

    /// The reason a number names; `None` for any other.
    pub fn from_number(number: u16) -> Option<AttachReason> {
        AttachReason::ALL.into_iter().find(|r| r.number() == number)
    }
}

// -- R9's reasons ------------------------------------------------------------------------------

/// Why the holder refuses a `CKPT_SIGN` (`CKPT_REFUSED`'s `H_REASON`): the rows of SHAPES-RING
/// §6.3's table, each a number of [`AttachReason`]. Anything else is not a reason of a checkpoint.
///
/// Row 3 of that table gives `Rewind / SpanTooBig / TooMany`: `TooMany` is `n` over 4,096 frames
/// and crosses as 132, the registry's `TooMany` ("an attach limit").
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CkptReason {
    /// The connection is not the one the channel was issued to (134).
    NotYours,
    /// The message is not 92 octets, or its label or channel id is wrong (135).
    Malformed,
    /// The message's key epoch is not the channel's current one (136): take the `REKEY`.
    EpochStale,
    /// `lo` is below the last signed `hi` (137): ranges only rise.
    Rewind,
    /// `hi` is more than 2^24 past the last signed `hi`, or `hi < lo`, or `n > hi - lo` (138).
    SpanTooBig,
    /// `n` is over 4,096 (132).
    TooMany,
    /// The channel is witnessed and the request carries no list (139).
    ListRequired,
    /// The list is not what the holder read in the range (140).
    ListDiffers,
    /// A rate ceiling was passed (141): ask again after `H_RETRY`.
    Rate,
}

impl CkptReason {
    /// Every reason, in the order of the table.
    pub const ALL: [CkptReason; 9] = [
        CkptReason::NotYours,
        CkptReason::Malformed,
        CkptReason::EpochStale,
        CkptReason::Rewind,
        CkptReason::SpanTooBig,
        CkptReason::TooMany,
        CkptReason::ListRequired,
        CkptReason::ListDiffers,
        CkptReason::Rate,
    ];

    /// The registry's reason.
    pub fn attach(self) -> AttachReason {
        match self {
            CkptReason::NotYours => AttachReason::NotYours,
            CkptReason::Malformed => AttachReason::Malformed,
            CkptReason::EpochStale => AttachReason::EpochStale,
            CkptReason::Rewind => AttachReason::Rewind,
            CkptReason::SpanTooBig => AttachReason::SpanTooBig,
            CkptReason::TooMany => AttachReason::TooMany,
            CkptReason::ListRequired => AttachReason::ListRequired,
            CkptReason::ListDiffers => AttachReason::ListDiffers,
            CkptReason::Rate => AttachReason::Rate,
        }
    }

    /// The `H_REASON` number.
    pub fn number(self) -> u16 {
        self.attach().number()
    }

    /// The reason a number names, if it is one of a checkpoint's.
    pub fn from_number(number: u16) -> Option<CkptReason> {
        CkptReason::ALL.into_iter().find(|r| r.number() == number)
    }

    /// What to do, as the table says: fix the request (`NotYours`, `Malformed`), fix the
    /// app's own state (a stale epoch, a range, a list), or wait (`Rate`).
    pub fn next(self) -> NextStep {
        match self {
            CkptReason::NotYours | CkptReason::Malformed => NextStep::FixRequest,
            CkptReason::Rate => NextStep::RetryLater,
            CkptReason::EpochStale
            | CkptReason::Rewind
            | CkptReason::SpanTooBig
            | CkptReason::TooMany
            | CkptReason::ListRequired
            | CkptReason::ListDiffers => NextStep::FixLocal,
        }
    }
}

/// Why the holder ends a delegated channel (`CHAN_END`) or a local read (`READ_END`): the
/// `H_REASON` of those two records. Two are the registry's (143, 144); the others are R9's own,
/// **160 to 167** (160-165 are assigned, 166-167 are free for R9's additions). Each record takes
/// the subset that is meaningful for it ([`EndReason::in_chan_end`], [`EndReason::in_read_end`]);
/// a number outside the subset is malformed in that record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EndReason {
    /// The holder is leaving or closing (143, `AttachReason::Closing`): reattach.
    Closing,
    /// The person withdrew the app's access (144, `AttachReason::GrantWithdrawn`).
    GrantWithdrawn,
    /// The person's trust moved (160): the audience, a sealed space's epoch or the person's own
    /// standing in it changed under the channel or the read.
    TrustMoved,
    /// The space's record dropped this device as a writer (161): `CHAN_END` only.
    WriterDropped,
    /// The sender is gone (162, SHAPES-RING §6.8): its ring ended, or its process died:
    /// `READ_END` only.
    SenderGone,
    /// The sender no longer stands (163): a revocation, a suspicion, a sealed space's moved
    /// audience (SHAPES-RING §6.6): `READ_END` only.
    StandingLost,
    /// The key rotation ended the session (164): the reader is not in the audience of the new
    /// key, so it stops at the re-key: `READ_END` only.
    KeyRotationEnded,
    /// The holder's witness read a frame from the app's ring inside a range it had signed (165,
    /// SHAPES-RING §6.5): the app wrote after the list was compared, and the channel is ended:
    /// `CHAN_END` only.
    WitnessLied,
}

impl EndReason {
    /// Every reason, in number order.
    pub const ALL: [EndReason; 8] = [
        EndReason::Closing,
        EndReason::GrantWithdrawn,
        EndReason::TrustMoved,
        EndReason::WriterDropped,
        EndReason::SenderGone,
        EndReason::StandingLost,
        EndReason::KeyRotationEnded,
        EndReason::WitnessLied,
    ];

    /// The `H_REASON` number.
    pub fn number(self) -> u16 {
        match self {
            EndReason::Closing => AttachReason::Closing.number(),
            EndReason::GrantWithdrawn => AttachReason::GrantWithdrawn.number(),
            EndReason::TrustMoved => 160,
            EndReason::WriterDropped => 161,
            EndReason::SenderGone => 162,
            EndReason::StandingLost => 163,
            EndReason::KeyRotationEnded => 164,
            EndReason::WitnessLied => 165,
        }
    }

    /// The reason a number names; `None` for any other.
    pub fn from_number(number: u16) -> Option<EndReason> {
        EndReason::ALL.into_iter().find(|r| r.number() == number)
    }

    /// What to do: reattach (`Closing`, `KeyRotationEnded`), ask the person (`GrantWithdrawn`,
    /// `TrustMoved`, `WriterDropped`), fix the app (`WitnessLied`), or nothing (`SenderGone`,
    /// `StandingLost`: the sender's own end, which the reader is told and need not mend).
    pub fn next(self) -> NextStep {
        match self {
            EndReason::Closing | EndReason::KeyRotationEnded => NextStep::RetryLater,
            EndReason::GrantWithdrawn | EndReason::TrustMoved | EndReason::WriterDropped => {
                NextStep::AskOwner
            }
            EndReason::WitnessLied => NextStep::FixLocal,
            EndReason::SenderGone | EndReason::StandingLost => NextStep::None,
        }
    }

    /// Whether `CHAN_END` may carry it.
    pub fn in_chan_end(self) -> bool {
        matches!(
            self,
            EndReason::Closing
                | EndReason::GrantWithdrawn
                | EndReason::TrustMoved
                | EndReason::WriterDropped
                | EndReason::WitnessLied
        )
    }

    /// Whether `READ_END` may carry it.
    pub fn in_read_end(self) -> bool {
        !matches!(self, EndReason::WriterDropped | EndReason::WitnessLied)
    }
}

// -- What came out of a REFUSED ----------------------------------------------------------------

/// A refusal of the attach layer, as it came.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachFailure {
    /// Which.
    pub reason: AttachReason,
    /// What to do, as the holder said.
    pub next: NextStep,
    /// The holder's words.
    pub text: String,
    /// Milliseconds before asking again is of use.
    pub retry_ms: Option<u64>,
}

/// A refusal this version cannot rebuild: a reason it does not know, or a detail that lacks what
/// its variant needs. It keeps what it has: the number, the next step and the words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownFailure {
    /// The `H_REASON` as it came.
    pub reason: u16,
    /// What to do, as the holder said.
    pub next: NextStep,
    /// The holder's words.
    pub text: String,
}

/// What a `REFUSED` says, rebuilt.
#[derive(Clone, Debug, PartialEq)]
pub enum Failure {
    /// A [`HeapError`], rebuilt.
    Heap(HeapError),
    /// An [`EmitError`], rebuilt.
    Emit(EmitError),
    /// A [`ServeError`], rebuilt.
    Serve(ServeError),
    /// A [`QueryError`], rebuilt.
    Query(QueryError),
    /// A [`ProofError`], rebuilt.
    Proof(ProofError),
    /// The attach layer's own.
    Attach(AttachFailure),
    /// None of those.
    Unknown(UnknownFailure),
}

impl Failure {
    /// What to do about it.
    pub fn next(&self) -> NextStep {
        match self {
            Failure::Heap(e) => e.next(),
            Failure::Emit(e) => e.next(),
            Failure::Serve(e) => e.next(),
            Failure::Query(e) => e.next(),
            Failure::Proof(e) => e.next(),
            Failure::Attach(a) => a.next,
            Failure::Unknown(u) => u.next,
        }
    }

    /// The words: the error's display, or the holder's text.
    pub fn text(&self) -> String {
        match self {
            Failure::Heap(e) => e.to_string(),
            Failure::Emit(e) => e.to_string(),
            Failure::Serve(e) => e.to_string(),
            Failure::Query(e) => e.to_string(),
            Failure::Proof(e) => e.to_string(),
            Failure::Attach(a) => a.text.clone(),
            Failure::Unknown(u) => u.text.clone(),
        }
    }

    /// The `H_REASON` number the failure crosses as.
    pub fn reason(&self) -> u16 {
        match self {
            Failure::Heap(e) => heap_parts(e).0,
            Failure::Emit(e) => emit_parts(e).0,
            Failure::Serve(e) => serve_parts(e).0,
            Failure::Query(e) => query_parts(e).0,
            Failure::Proof(e) => proof_parts(e).0,
            Failure::Attach(a) => a.reason.number(),
            Failure::Unknown(u) => u.reason,
        }
    }
}

// -- Fitting what the wire bounds --------------------------------------------------------------

/// `s` cut to at most [`TEXT_MAX`] octets at a character boundary.
fn fit_text(s: &str) -> String {
    if s.len() <= TEXT_MAX {
        return s.to_owned();
    }
    let mut cut = TEXT_MAX;
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s[..cut].to_owned()
}

/// `name` cut to the components that fit in `max` octets.
fn fit_name(name: &Name, max: usize) -> Name {
    let mut octets = 0;
    let fits = name
        .components()
        .iter()
        .take_while(|c| {
            octets += tlv_size(c.typ, c.value.len());
            octets <= max
        })
        .count();
    if fits == name.len() {
        name.clone()
    } else {
        Name::from_components(name.components()[..fits].iter().cloned())
    }
}

fn nm(name: &Name) -> Option<Name> {
    Some(fit_name(name, NAME_MAX))
}

fn path(name: &Name) -> Option<Name> {
    Some(fit_name(name, PATH_MAX))
}

fn txt(s: &str) -> Option<String> {
    Some(fit_text(s))
}

fn ms_up(d: Duration) -> u64 {
    u64::try_from(d.as_nanos().div_ceil(1_000_000)).unwrap_or(u64::MAX)
}

// -- Refusal <-> Verdict -----------------------------------------------------------------------

/// A [`Refusal`] as the wire carries it: its number (1 `OutsideCut`, 2 `Lapsed`, 3 `NotMember`,
/// 4 `NotOwnerDevice`, 5 `NotOwnerEpoch`, 6 `BadSignature`, 7 `Unsealed`, 8 `Sealed`,
/// 9 `Suspected`, 10 `Untrusted`, 11 `Chain`, 12 `Fragmented`) and the fields that number uses.
pub fn refusal_verdict(why: &Refusal) -> Verdict {
    let number = |number| Verdict {
        number,
        ..Verdict::default()
    };
    match why {
        Refusal::OutsideCut(cut) => Verdict {
            device: nm(&cut.device),
            keeps_to: Some(cut.keeps_to),
            ..number(1)
        },
        Refusal::Lapsed { not_after, now } => Verdict {
            not_after: Some(not_after.0),
            now: Some(now.0),
            ..number(2)
        },
        Refusal::NotMember => number(3),
        Refusal::NotOwnerDevice => number(4),
        Refusal::NotOwnerEpoch => number(5),
        Refusal::BadSignature => number(6),
        Refusal::Unsealed => number(7),
        Refusal::Sealed => number(8),
        Refusal::Suspected { key, since } => Verdict {
            key: nm(key),
            since: Some(since.0),
            ..number(9)
        },
        Refusal::Untrusted { why } => Verdict {
            why: txt(why),
            ..number(10)
        },
        Refusal::Chain => number(11),
        Refusal::Fragmented => number(12),
    }
}

/// The [`Refusal`] a verdict names, refused if its number is unknown or a field its number
/// needs is absent.
pub fn refusal_from_verdict(v: &Verdict) -> Result<Refusal, WireError> {
    let need = WireError::Malformed {
        what: "a verdict lacks a field its number needs",
    };
    Ok(match v.number {
        1 => Refusal::OutsideCut(Cut {
            device: v.device.clone().ok_or(need.clone())?,
            keeps_to: v.keeps_to.ok_or(need)?,
        }),
        2 => Refusal::Lapsed {
            not_after: Timestamp(v.not_after.ok_or(need.clone())?),
            now: Timestamp(v.now.ok_or(need)?),
        },
        3 => Refusal::NotMember,
        4 => Refusal::NotOwnerDevice,
        5 => Refusal::NotOwnerEpoch,
        6 => Refusal::BadSignature,
        7 => Refusal::Unsealed,
        8 => Refusal::Sealed,
        9 => Refusal::Suspected {
            key: v.key.clone().ok_or(need.clone())?,
            since: Timestamp(v.since.ok_or(need)?),
        },
        10 => Refusal::Untrusted {
            why: v.why.clone().ok_or(need)?,
        },
        11 => Refusal::Chain,
        12 => Refusal::Fragmented,
        _ => {
            return Err(WireError::Malformed {
                what: "a verdict's number is 1 to 12",
            });
        }
    })
}

// -- The five enums, to parts and back ---------------------------------------------------------

/// `H_REASON` of [`HeapError::Introduction`].
pub const INTRODUCTION: u16 = 12;

/// Whether an error the wire carries as [`INTRODUCTION`] is one this version rebuilds, checked as
/// it is decoded (the refusal is fail-closed, never [`Failure::Unknown`]): its detail names a
/// refusal by its word and carries words that are not empty, and its next step is that
/// refusal's. A record that fails is a decode error, which closes the whole attach link (the
/// attached node's read loop faults on it); a new word needs a new attach `A_VERSION`.
pub(crate) fn check_introduction(next: NextStep, d: Option<&Detail>) -> Result<(), WireError> {
    let d = d.ok_or(WireError::Malformed {
        what: "an introduction's refusal (H_REASON 12) lacks the detail with its code and words: \
               the holder breaks the schema, so the link is closed; update the holder (or the \
               app) so both speak the same attach version",
    })?;
    let code = d
        .what
        .as_deref()
        .and_then(IntroRefused::from_word)
        .ok_or(WireError::Malformed {
            what: "an introduction's refusal (H_REASON 12) names none of unknown, used, expired, \
                   closed, hint-mismatch, too-large, inviter-conflict, so the link is closed; \
                   update the app to a version that knows the word (a holder must not send a \
                   new word without a new attach A_VERSION)",
        })?;
    if d.text.as_deref().is_none_or(str::is_empty) {
        return Err(WireError::Malformed {
            what: "an introduction's refusal (H_REASON 12) lacks its words: the holder breaks \
                   the schema, so the link is closed; update the holder (or the app) so both \
                   speak the same attach version",
        });
    }
    if next != code.next() {
        return Err(WireError::Malformed {
            what: "an introduction's refusal (H_REASON 12) is of the class AskOwner and says \
                   another: the holder breaks the schema, so the link is closed; update the \
                   holder (or the app) so both speak the same attach version",
        });
    }
    Ok(())
}

fn heap_parts(e: &HeapError) -> (u16, Detail) {
    let mut d = Detail::default();
    let reason = match e {
        HeapError::Unavailable { name } => {
            d.name = nm(name);
            1
        }
        HeapError::NotReady { name, why } => {
            (d.name, d.text) = (nm(name), txt(why));
            2
        }
        HeapError::BadName { name, why } => {
            (d.name, d.text) = (nm(name), txt(why));
            3
        }
        HeapError::TooLarge { name, limit } => {
            (d.name, d.limit) = (nm(name), Some(*limit));
            4
        }
        HeapError::NotAllowed {
            space,
            refused,
            why,
        } => {
            (d.space, d.what, d.text) = (nm(space), txt(refused.word()), txt(why));
            5
        }
        HeapError::Sealed { space } => {
            d.space = nm(space);
            6
        }
        HeapError::NotOwner { space } => {
            d.space = nm(space);
            7
        }
        HeapError::Refused { name, why } => {
            (d.name, d.verdict) = (nm(name), Some(refusal_verdict(why)));
            8
        }
        HeapError::BadRequest { why } => {
            d.text = txt(why);
            9
        }
        HeapError::Local { reason } => {
            d.text = txt(reason);
            10
        }
        HeapError::HalfHandedOver { reason } => {
            d.text = txt(reason);
            11
        }
        HeapError::Introduction { code, why } => {
            (d.what, d.text) = (txt(code.word()), txt(why));
            INTRODUCTION
        }
    };
    (reason, d)
}

fn heap_from(reason: u16, d: &Detail) -> Option<HeapError> {
    Some(match reason {
        1 => HeapError::Unavailable {
            name: d.name.clone()?,
        },
        2 => HeapError::NotReady {
            name: d.name.clone()?,
            why: d.text.clone()?,
        },
        3 => HeapError::BadName {
            name: d.name.clone()?,
            why: d.text.clone()?,
        },
        4 => HeapError::TooLarge {
            name: d.name.clone()?,
            limit: d.limit?,
        },
        5 => HeapError::NotAllowed {
            space: d.space.clone()?,
            refused: Access::from_word(d.what.as_deref()?)?,
            why: d.text.clone()?,
        },
        6 => HeapError::Sealed {
            space: d.space.clone()?,
        },
        7 => HeapError::NotOwner {
            space: d.space.clone()?,
        },
        8 => HeapError::Refused {
            name: d.name.clone()?,
            why: refusal_from_verdict(d.verdict.as_ref()?).ok()?,
        },
        9 => HeapError::BadRequest {
            why: d.text.clone()?,
        },
        10 => HeapError::Local {
            reason: d.text.clone()?,
        },
        11 => HeapError::HalfHandedOver {
            reason: d.text.clone()?,
        },
        INTRODUCTION => HeapError::Introduction {
            code: IntroRefused::from_word(d.what.as_deref()?)?,
            why: d.text.clone()?,
        },
        _ => return None,
    })
}

fn emit_parts(e: &EmitError) -> (u16, Detail) {
    let mut d = Detail::default();
    let reason = match e {
        EmitError::NotWriter { space, why } => {
            (d.space, d.text) = (nm(space), txt(why));
            16
        }
        EmitError::NotReady { space, why } => {
            (d.space, d.text) = (nm(space), txt(why));
            17
        }
        EmitError::TooLarge { what, size, max } => {
            d.what = txt(what);
            (d.size, d.max) = (Some(*size as u64), Some(*max as u64));
            18
        }
        EmitError::Congested { retry_after } => {
            d.retry_after_ms = Some(ms_up(*retry_after));
            19
        }
        EmitError::NoStream { what } => {
            d.what = txt(what);
            20
        }
        EmitError::FixRequest { why } => {
            d.text = txt(why);
            21
        }
        EmitError::SequenceExhausted => 22,
        EmitError::Local { reason } => {
            d.text = txt(reason);
            23
        }
    };
    (reason, d)
}

fn emit_from(reason: u16, d: &Detail, words: Option<&str>) -> Option<EmitError> {
    let unknown_what = || EmitError::FixRequest {
        why: words.map_or_else(
            || "the holder refused for a limit this version has no name for".to_owned(),
            str::to_owned,
        ),
    };
    Some(match reason {
        16 => EmitError::NotWriter {
            space: d.space.clone()?,
            why: d.text.clone()?,
        },
        17 => EmitError::NotReady {
            space: d.space.clone()?,
            why: d.text.clone()?,
        },
        18 => match intern(d.what.as_deref()?) {
            Some(what) => EmitError::TooLarge {
                what,
                size: usize::try_from(d.size?).ok()?,
                max: usize::try_from(d.max?).ok()?,
            },
            None => unknown_what(),
        },
        19 => EmitError::Congested {
            retry_after: Duration::from_millis(d.retry_after_ms?),
        },
        20 => match intern(d.what.as_deref()?) {
            Some(what) => EmitError::NoStream { what },
            None => unknown_what(),
        },
        21 => EmitError::FixRequest {
            why: d.text.clone()?,
        },
        22 => EmitError::SequenceExhausted,
        23 => EmitError::Local {
            reason: d.text.clone()?,
        },
        _ => return None,
    })
}

fn serve_parts(e: &ServeError) -> (u16, Detail) {
    let mut d = Detail::default();
    let reason = match e {
        ServeError::NotWriter { space, why } => {
            (d.space, d.text) = (nm(space), txt(why));
            32
        }
        ServeError::NotReady { space, why } => {
            (d.space, d.text) = (nm(space), txt(why));
            33
        }
        ServeError::Overlap { existing } => {
            d.path = path(existing);
            34
        }
        ServeError::TooMany { max } => {
            d.max = Some(*max as u64);
            35
        }
        ServeError::BadPrefix { size, max } => {
            (d.size, d.max) = (Some(*size as u64), Some(*max as u64));
            36
        }
    };
    (reason, d)
}

fn serve_from(reason: u16, d: &Detail) -> Option<ServeError> {
    Some(match reason {
        32 => ServeError::NotWriter {
            space: d.space.clone()?,
            why: d.text.clone()?,
        },
        33 => ServeError::NotReady {
            space: d.space.clone()?,
            why: d.text.clone()?,
        },
        34 => ServeError::Overlap {
            existing: d.path.clone()?,
        },
        35 => ServeError::TooMany {
            max: usize::try_from(d.max?).ok()?,
        },
        36 => ServeError::BadPrefix {
            size: usize::try_from(d.size?).ok()?,
            max: usize::try_from(d.max?).ok()?,
        },
        _ => return None,
    })
}

/// A query error as its reason and detail; its next step is `e.next()`.
pub fn query_parts(e: &QueryError) -> (u16, Detail) {
    let mut d = Detail::default();
    let reason = match e {
        QueryError::NoServer { path: p } => {
            d.path = path(p);
            48
        }
        QueryError::NotListed => 49,
        QueryError::NotServed { path: p } => {
            d.path = path(p);
            50
        }
        QueryError::Busy => 51,
        QueryError::NotYet => 52,
        QueryError::Unreachable => 53,
        QueryError::TooLarge { what, max } => {
            (d.what, d.max) = (txt(what), Some(*max));
            54
        }
        QueryError::AnswerTooLarge { size, max } => {
            (d.size, d.max) = (Some(*size as u64), Some(*max as u64));
            55
        }
        QueryError::BadAnswer { why } => {
            d.text = txt(why);
            56
        }
        QueryError::TooManyOutstanding => 57,
        QueryError::NotWriter { device } => {
            d.name = nm(device);
            58
        }
        QueryError::NotReady { why } => {
            d.text = txt(why);
            59
        }
        QueryError::NoSession { why } => {
            // The setup's refusal crosses as its words; its next step is the error's.
            d.text = txt(&why.to_string());
            60
        }
        QueryError::Congested => 61,
    };
    (reason, d)
}

/// The query error a reason (48 to 61), a next step and a detail name; `None` when the detail
/// lacks what the variant needs.
pub fn query_from(reason: u16, next: NextStep, d: &Detail) -> Option<QueryError> {
    Some(match reason {
        48 => QueryError::NoServer {
            path: d.path.clone()?,
        },
        49 => QueryError::NotListed,
        50 => QueryError::NotServed {
            path: d.path.clone()?,
        },
        51 => QueryError::Busy,
        52 => QueryError::NotYet,
        53 => QueryError::Unreachable,
        54 => QueryError::TooLarge {
            what: intern(d.what.as_deref()?).unwrap_or(WHAT_UNKNOWN),
            max: d.max?,
        },
        55 => QueryError::AnswerTooLarge {
            size: usize::try_from(d.size?).ok()?,
            max: usize::try_from(d.max?).ok()?,
        },
        56 => QueryError::BadAnswer {
            why: d.text.clone()?,
        },
        57 => QueryError::TooManyOutstanding,
        58 => QueryError::NotWriter {
            device: d.name.clone()?,
        },
        59 => QueryError::NotReady {
            why: d.text.clone()?,
        },
        60 => QueryError::NoSession {
            why: ChanError::Holder {
                text: d.text.clone()?,
                next,
            },
        },
        61 => QueryError::Congested,
        _ => return None,
    })
}

fn proof_parts(e: &ProofError) -> (u16, Detail) {
    let mut d = Detail::default();
    let reason = match e {
        ProofError::Malformed { why } => {
            d.text = txt(why);
            64
        }
        ProofError::OtherSpace { proof, held } => {
            (d.name, d.space) = (nm(proof), nm(held));
            65
        }
        ProofError::NoRecord => 66,
        ProofError::Question { why } => {
            d.text = txt(why);
            67
        }
        ProofError::AskerNotListed { asker, why } => {
            (d.name, d.text) = (nm(asker), txt(why));
            68
        }
        ProofError::Unrelated { why } => {
            d.text = txt(why);
            69
        }
        ProofError::Answer { why } => {
            d.text = txt(why);
            70
        }
        ProofError::ServerNotWriter { server, why } => {
            (d.name, d.text) = (nm(server), txt(why));
            71
        }
        ProofError::NotJudged { why } => {
            d.text = txt(why);
            72
        }
    };
    (reason, d)
}

fn proof_from(reason: u16, d: &Detail) -> Option<ProofError> {
    Some(match reason {
        64 => ProofError::Malformed {
            why: d.text.clone()?,
        },
        65 => ProofError::OtherSpace {
            proof: d.name.clone()?,
            held: d.space.clone()?,
        },
        66 => ProofError::NoRecord,
        67 => ProofError::Question {
            why: d.text.clone()?,
        },
        68 => ProofError::AskerNotListed {
            asker: d.name.clone()?,
            why: d.text.clone()?,
        },
        69 => ProofError::Unrelated {
            why: d.text.clone()?,
        },
        70 => ProofError::Answer {
            why: d.text.clone()?,
        },
        71 => ProofError::ServerNotWriter {
            server: d.name.clone()?,
            why: d.text.clone()?,
        },
        72 => ProofError::NotJudged {
            why: d.text.clone()?,
        },
        _ => return None,
    })
}

// -- REFUSED -----------------------------------------------------------------------------------

impl Refused {
    fn of(
        req: u64,
        reason: u16,
        next: NextStep,
        display: &str,
        detail: Detail,
        retry_ms: Option<u64>,
    ) -> Refused {
        Refused {
            req,
            reason,
            next,
            text: txt(display),
            retry_ms,
            detail: (detail != Detail::default()).then(|| Box::new(detail)),
        }
    }

    /// The `REFUSED` that answers request `req` with `e`.
    pub fn from_heap(req: u64, e: &HeapError) -> Refused {
        let (reason, detail) = heap_parts(e);
        Refused::of(req, reason, e.next(), &e.to_string(), detail, None)
    }

    /// The `REFUSED` that answers request `req` with `e`.
    pub fn from_emit(req: u64, e: &EmitError) -> Refused {
        let (reason, detail) = emit_parts(e);
        let retry = match e {
            EmitError::Congested { retry_after } => Some(ms_up(*retry_after)),
            _ => None,
        };
        Refused::of(req, reason, e.next(), &e.to_string(), detail, retry)
    }

    /// The `REFUSED` that answers request `req` with `e`.
    pub fn from_serve(req: u64, e: &ServeError) -> Refused {
        let (reason, detail) = serve_parts(e);
        Refused::of(req, reason, e.next(), &e.to_string(), detail, None)
    }

    /// The `REFUSED` that answers request `req` with `e`.
    pub fn from_query(req: u64, e: &QueryError) -> Refused {
        let (reason, detail) = query_parts(e);
        Refused::of(req, reason, e.next(), &e.to_string(), detail, None)
    }

    /// The `REFUSED` that answers request `req` with `e`.
    pub fn from_proof(req: u64, e: &ProofError) -> Refused {
        let (reason, detail) = proof_parts(e);
        Refused::of(req, reason, e.next(), &e.to_string(), detail, None)
    }

    /// The `REFUSED` of the attach layer: `text` says why and what to do.
    pub fn attach(
        req: u64,
        reason: AttachReason,
        next: NextStep,
        text: impl AsRef<str>,
        retry_ms: Option<u64>,
    ) -> Refused {
        Refused::of(
            req,
            reason.number(),
            next,
            text.as_ref(),
            Detail::default(),
            retry_ms,
        )
    }

    /// What this refusal says, rebuilt as the variant that was sent. A reason this version does
    /// not know, or a detail that lacks what its variant needs, is [`Failure::Unknown`] with the
    /// reason, the next step and the words.
    pub fn failure(&self) -> Failure {
        let empty = Detail::default();
        let d = self.detail.as_deref().unwrap_or(&empty);
        let words = self.text.as_deref();
        let r = self.reason;
        let rebuilt = match r {
            1..=15 => heap_from(r, d).map(Failure::Heap),
            16..=31 => emit_from(r, d, words).map(Failure::Emit),
            32..=47 => serve_from(r, d).map(Failure::Serve),
            48..=63 => query_from(r, self.next, d).map(Failure::Query),
            64..=79 => proof_from(r, d).map(Failure::Proof),
            _ => AttachReason::from_number(r).map(|reason| {
                Failure::Attach(AttachFailure {
                    reason,
                    next: self.next,
                    text: words.unwrap_or_default().to_owned(),
                    retry_ms: self.retry_ms,
                })
            }),
        };
        rebuilt.unwrap_or_else(|| {
            Failure::Unknown(UnknownFailure {
                reason: r,
                next: self.next,
                text: words.map_or_else(
                    || format!("the holder refused (reason {r}) and gave no words; see its log"),
                    str::to_owned,
                ),
            })
        })
    }
}

// -- Notices -----------------------------------------------------------------------------------

impl NoticeBody {
    /// The notice of a [`GetNotice`] for the wire (the table of SHAPES-ATTACH §4.4), or `None`
    /// for one that is never told on a `WATCH`: the live side's and the state's, which the app
    /// makes itself, and [`GetNotice::HolderChanged`], which is the app's own and which no body
    /// can say (the match has no wildcard: a variant added to `GetNotice` is decided here).
    pub fn of(notice: &GetNotice) -> Option<NoticeBody> {
        Some(match notice {
            GetNotice::Withdrawn { id, why } => NoticeBody::withdrawn(id, why),
            GetNotice::Lagged { missed } => NoticeBody::Lagged { missed: *missed },
            GetNotice::WithdrawalsMissed { missed } => {
                NoticeBody::WithdrawalsMissed { missed: *missed }
            }
            GetNotice::HeadsEnded { path, ids } => NoticeBody::HeadsEnded {
                path: fit_name(path, PATH_MAX),
                ids: ids.clone(),
            },
            GetNotice::KeptEnded { why } => NoticeBody::KeptEnded { why: fit_text(why) },
            GetNotice::HeadsCapped { path, hidden } => NoticeBody::HeadsCapped {
                path: fit_name(path, PATH_MAX),
                hidden: *hidden,
            },
            GetNotice::QueryFailed { server, why } => NoticeBody::query_failed(server, why),
            GetNotice::AnswersDone {
                asked,
                answered,
                refused,
                failed,
                silent,
                not_asked,
            } => NoticeBody::AnswersDone {
                counts: [*asked, *answered, *refused, *failed, *silent, *not_asked],
            },
            GetNotice::LiveEnded(_)
            | GetNotice::AuthorEnded { .. }
            | GetNotice::Retracted { .. }
            | GetNotice::Members(_)
            | GetNotice::Epoch(_)
            | GetNotice::Ready(_)
            | GetNotice::EpochKey(_)
            | GetNotice::Alert(_)
            | GetNotice::HolderChanged => return None,
        })
    }

    /// The [`GetNotice`] a notice says; `Ok(None)` for notice 1 (the listing is read), which is
    /// a marker of the stream and not a notice of `get`. A body that lacks what its notice needs
    /// (a verdict of an unknown number, a query failure whose detail is incomplete) is an error:
    /// the holder sent what it should not have. No body is [`GetNotice::HolderChanged`].
    pub fn into_notice(self) -> Result<Option<GetNotice>, WireError> {
        let bad = |what| WireError::Malformed { what };
        Ok(Some(match self {
            NoticeBody::CaughtUp => return Ok(None),
            NoticeBody::Withdrawn { id, why } => GetNotice::Withdrawn {
                id,
                why: refusal_from_verdict(&why)?,
            },
            NoticeBody::Lagged { missed } => GetNotice::Lagged { missed },
            NoticeBody::WithdrawalsMissed { missed } => GetNotice::WithdrawalsMissed { missed },
            NoticeBody::HeadsEnded { path, ids } => GetNotice::HeadsEnded { path, ids },
            NoticeBody::KeptEnded { why } => GetNotice::KeptEnded { why },
            NoticeBody::HeadsCapped { path, hidden } => GetNotice::HeadsCapped { path, hidden },
            NoticeBody::QueryFailed {
                server,
                reason,
                next,
                detail,
            } => GetNotice::QueryFailed {
                server,
                why: query_from(reason, next, &detail)
                    .ok_or(bad("a query failure's detail lacks what its reason needs"))?,
            },
            NoticeBody::AnswersDone { counts } => GetNotice::AnswersDone {
                asked: counts[0],
                answered: counts[1],
                refused: counts[2],
                failed: counts[3],
                silent: counts[4],
                not_asked: counts[5],
            },
        }))
    }

    /// Notice 2: the applied entry `id` was refused after the fact for `why` (told whether or not
    /// this stream gave it).
    pub fn withdrawn(id: &EntryId, why: &Refusal) -> NoticeBody {
        NoticeBody::Withdrawn {
            id: id.clone(),
            why: refusal_verdict(why),
        }
    }

    /// Notice 8: the query to `server` failed with `why`.
    pub fn query_failed(server: &Name, why: &QueryError) -> NoticeBody {
        let (reason, detail) = query_parts(why);
        NoticeBody::QueryFailed {
            server: fit_name(server, NAME_MAX),
            reason,
            next: why.next(),
            detail: Box::new(detail),
        }
    }

    /// The entry and the [`Refusal`] of a notice 2; `None` for any other notice or a verdict
    /// that names no refusal.
    pub fn withdrawal(&self) -> Option<(EntryId, Refusal)> {
        match self {
            NoticeBody::Withdrawn { id, why } => {
                Some((id.clone(), refusal_from_verdict(why).ok()?))
            }
            _ => None,
        }
    }

    /// The server and the [`QueryError`] of a notice 8, rebuilt; `None` for any other notice or
    /// a detail that lacks what the variant needs.
    pub fn query_failure(&self) -> Option<(Name, QueryError)> {
        match self {
            NoticeBody::QueryFailed {
                server,
                reason,
                next,
                detail,
            } => Some((server.clone(), query_from(*reason, *next, detail)?)),
            _ => None,
        }
    }
}

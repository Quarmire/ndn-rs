//! Errors across the link: the acceptance test of SHAPES-ATTACH §4.7 over every variant of
//! `HeapError`, `EmitError`, `ServeError`, `QueryError` and `ProofError`, the `H_REASON`
//! registry, and the interned `what` strings.

use std::collections::BTreeSet;
use std::time::Duration;

use bytes::Bytes;
use ndn_foundation_types::Name;

use super::error_map::{AttachFailure, AttachReason, CkptReason, EndReason, Failure, WHATS};
use super::wire::{self, NoticeBody, Record, Refused};
use crate::chan::error::ChanError;
use crate::{
    Alert, Cut, EmitError, EntryId, GetNotice, HeapError, Members, NextStep, ProofError,
    QueryError, Refusal, RefusalCode, ServeError, Timestamp,
};

fn n(uri: &str) -> Name {
    uri.parse().expect("a valid name")
}

fn id() -> EntryId {
    EntryId {
        device: n("/d"),
        seq: 9,
        digest: [7; 32],
    }
}

/// Across the wire: the record's octets and back.
fn across(refused: Refused) -> Refused {
    let octets = Record::Refused(refused).encode().expect("encodes");
    match wire::decode(octets).expect("decodes").expect("not skipped") {
        Record::Refused(r) => r,
        other => panic!("not a REFUSED: {other:?}"),
    }
}

// -- The variants, listed under an exhaustive match so a new one breaks the build ----------------

fn refusals() -> Vec<Refusal> {
    // Each arm is the index of a variant; a variant added to `Refusal` fails to compile here.
    fn index(r: &Refusal) -> usize {
        match r {
            Refusal::OutsideCut(_) => 0,
            Refusal::Lapsed { .. } => 1,
            Refusal::NotMember => 2,
            Refusal::NotOwnerDevice => 3,
            Refusal::NotOwnerEpoch => 4,
            Refusal::BadSignature => 5,
            Refusal::Unsealed => 6,
            Refusal::Sealed => 7,
            Refusal::Suspected { .. } => 8,
            Refusal::Untrusted { .. } => 9,
            Refusal::Chain => 10,
            Refusal::Fragmented => 11,
        }
    }
    let all = vec![
        Refusal::OutsideCut(Cut {
            device: n("/dev/one"),
            keeps_to: 41,
        }),
        Refusal::Lapsed {
            not_after: Timestamp(1_700_000_000_000),
            now: Timestamp(1_800_000_000_000),
        },
        Refusal::NotMember,
        Refusal::NotOwnerDevice,
        Refusal::NotOwnerEpoch,
        Refusal::BadSignature,
        Refusal::Unsealed,
        Refusal::Sealed,
        Refusal::Suspected {
            key: n("/dev/one/KEY/1"),
            since: Timestamp(1_750_000_000_000),
        },
        Refusal::Untrusted {
            why: "the chain is broken: émigré".into(),
        },
        Refusal::Chain,
        Refusal::Fragmented,
    ];
    let seen: BTreeSet<usize> = all.iter().map(index).collect();
    assert_eq!(seen.len(), all.len());
    assert_eq!(
        seen,
        (0..12).collect::<BTreeSet<_>>(),
        "a Refusal variant has no sample"
    );
    all
}

pub(super) fn heap_errors() -> Vec<HeapError> {
    fn index(e: &HeapError) -> usize {
        match e {
            HeapError::Unavailable { .. } => 0,
            HeapError::NotReady { .. } => 1,
            HeapError::BadName { .. } => 2,
            HeapError::TooLarge { .. } => 3,
            HeapError::NotAllowed { .. } => 4,
            HeapError::Sealed { .. } => 5,
            HeapError::NotOwner { .. } => 6,
            HeapError::Refused { .. } => 7,
            HeapError::BadRequest { .. } => 8,
            HeapError::Local { .. } => 9,
            HeapError::HalfHandedOver { .. } => 10,
            HeapError::Introduction { .. } => 11,
        }
    }
    let mut all = vec![
        HeapError::Unavailable {
            name: n("/p/32=data/s/k"),
        },
        HeapError::NotReady {
            name: n("/p/32=data/s"),
            why: "the epoch key is asked for".into(),
        },
        HeapError::BadName {
            name: n("/x"),
            why: "not a space".into(),
        },
        HeapError::TooLarge {
            name: n("/p/32=data/s/big"),
            limit: 67_108_864,
        },
        HeapError::NotAllowed {
            space: n("/p/32=data/s"),
            refused: crate::Access::Read,
            why: "the person has not allowed it".into(),
        },
        HeapError::Sealed {
            space: n("/p/32=data/s"),
        },
        HeapError::NotOwner {
            space: n("/p/32=data/s"),
        },
        HeapError::BadRequest {
            why: "kept: false, live: Off, ask: None".into(),
        },
        HeapError::Local {
            reason: "the store failed: disk full".into(),
        },
        HeapError::HalfHandedOver {
            reason: "the handover's task panicked".into(),
        },
    ];
    for why in refusals() {
        all.push(HeapError::Refused {
            name: n("/d/32=log/s/7"),
            why,
        });
    }
    for code in crate::IntroRefused::ALL {
        all.push(HeapError::Introduction {
            code,
            why: "the offer was used by someone else: ask the inviter for a new code".into(),
        });
    }
    let seen: BTreeSet<usize> = all.iter().map(index).collect();
    assert_eq!(
        seen,
        (0..12).collect::<BTreeSet<_>>(),
        "a HeapError variant has no sample"
    );
    all
}

fn emit_errors() -> Vec<EmitError> {
    fn index(e: &EmitError) -> usize {
        match e {
            EmitError::NotWriter { .. } => 0,
            EmitError::NotReady { .. } => 1,
            EmitError::TooLarge { .. } => 2,
            EmitError::Congested { .. } => 3,
            EmitError::NoStream { .. } => 4,
            EmitError::FixRequest { .. } => 5,
            EmitError::SequenceExhausted => 6,
            EmitError::Local { .. } => 7,
        }
    }
    let mut all = vec![
        EmitError::NotWriter {
            space: n("/p/32=data/s"),
            why: "a reader's device never emits".into(),
        },
        EmitError::NotReady {
            space: n("/p/32=data/s"),
            why: "no epoch yet".into(),
        },
        EmitError::Congested {
            retry_after: Duration::from_millis(50),
        },
        EmitError::FixRequest {
            why: "Latest never blocks".into(),
        },
        EmitError::SequenceExhausted,
        EmitError::Local {
            reason: "no forwarder".into(),
        },
    ];
    // Every interned `what`, as each error that carries one.
    for what in WHATS {
        all.push(EmitError::TooLarge {
            what,
            size: 70_000,
            max: 65_536,
        });
        all.push(EmitError::NoStream { what });
    }
    let seen: BTreeSet<usize> = all.iter().map(index).collect();
    assert_eq!(
        seen,
        (0..8).collect::<BTreeSet<_>>(),
        "an EmitError variant has no sample"
    );
    all
}

pub(super) fn serve_errors() -> Vec<ServeError> {
    fn index(e: &ServeError) -> usize {
        match e {
            ServeError::NotWriter { .. } => 0,
            ServeError::NotReady { .. } => 1,
            ServeError::Overlap { .. } => 2,
            ServeError::TooMany { .. } => 3,
            ServeError::BadPrefix { .. } => 4,
        }
    }
    let all = vec![
        ServeError::NotWriter {
            space: n("/p/32=data/s"),
            why: "reader".into(),
        },
        ServeError::NotReady {
            space: n("/p/32=data/s"),
            why: "no record".into(),
        },
        ServeError::Overlap {
            existing: n("/svc/a"),
        },
        ServeError::TooMany { max: 64 },
        ServeError::BadPrefix {
            size: 300,
            max: 255,
        },
    ];
    let seen: BTreeSet<usize> = all.iter().map(index).collect();
    assert_eq!(
        seen,
        (0..5).collect::<BTreeSet<_>>(),
        "a ServeError variant has no sample"
    );
    all
}

fn chan_errors() -> Vec<ChanError> {
    fn index(e: &ChanError) -> usize {
        match e {
            ChanError::BadName { .. } => 0,
            ChanError::NotReady { .. } => 1,
            ChanError::NotAllowed { .. } => 2,
            ChanError::NotAnswered { .. } => 3,
            ChanError::Unreachable { .. } => 4,
            ChanError::Busy { .. } => 5,
            ChanError::Superseded { .. } => 6,
            ChanError::Refused { .. } => 7,
            ChanError::SenderNotWriter { .. } => 8,
            ChanError::BadAnswer { .. } => 9,
            ChanError::Local { .. } => 10,
            ChanError::Holder { .. } => 11,
        }
    }
    let mut all = vec![
        ChanError::BadName {
            name: n("/x"),
            why: "no device".into(),
        },
        ChanError::NotReady {
            space: n("/p/32=data/s"),
            why: "no record".into(),
        },
        ChanError::NotAllowed {
            space: n("/p/32=data/s"),
            why: "not a member".into(),
        },
        ChanError::NotAnswered { sender: n("/d") },
        ChanError::Unreachable { sender: n("/d") },
        ChanError::Busy { sender: n("/d") },
        ChanError::Superseded { sender: n("/d") },
        ChanError::SenderNotWriter {
            sender: n("/d"),
            space: n("/p/32=data/s"),
            why: "reader".into(),
        },
        ChanError::BadAnswer {
            sender: n("/d"),
            why: "no key".into(),
        },
        ChanError::Local {
            reason: "no key".into(),
        },
        ChanError::Holder {
            text: "the holder's words".into(),
            next: NextStep::UseOwnerDevice,
        },
    ];
    for code in [
        RefusalCode::Busy,
        RefusalCode::StaleEpoch,
        RefusalCode::TooMany,
        RefusalCode::NotReady,
        RefusalCode::NoSuchSlot,
        RefusalCode::NotAudience,
        RefusalCode::NoStream,
    ] {
        all.push(ChanError::Refused {
            sender: n("/d"),
            code,
            text: "no".into(),
            retry_ms: 250,
        });
    }
    let seen: BTreeSet<usize> = all.iter().map(index).collect();
    assert_eq!(
        seen,
        (0..12).collect::<BTreeSet<_>>(),
        "a ChanError variant has no sample"
    );
    all
}

fn query_errors() -> Vec<QueryError> {
    fn index(e: &QueryError) -> usize {
        match e {
            QueryError::NoServer { .. } => 0,
            QueryError::NotListed => 1,
            QueryError::NotServed { .. } => 2,
            QueryError::Busy => 3,
            QueryError::NotYet => 4,
            QueryError::Unreachable => 5,
            QueryError::TooLarge { .. } => 6,
            QueryError::AnswerTooLarge { .. } => 7,
            QueryError::BadAnswer { .. } => 8,
            QueryError::TooManyOutstanding => 9,
            QueryError::NotWriter { .. } => 10,
            QueryError::NotReady { .. } => 11,
            QueryError::NoSession { .. } => 12,
            QueryError::Congested => 13,
        }
    }
    let mut all = vec![
        QueryError::NoServer { path: n("/svc/a") },
        QueryError::NotListed,
        QueryError::NotServed {
            path: n("/svc/a/b"),
        },
        QueryError::Busy,
        QueryError::NotYet,
        QueryError::Unreachable,
        QueryError::AnswerTooLarge {
            size: 9000,
            max: 4096,
        },
        QueryError::BadAnswer {
            why: "signature".into(),
        },
        QueryError::TooManyOutstanding,
        QueryError::NotWriter { device: n("/p/d") },
        QueryError::NotReady {
            why: "no forwarder".into(),
        },
        QueryError::Congested,
    ];
    for what in WHATS {
        all.push(QueryError::TooLarge { what, max: 2048 });
    }
    for why in chan_errors() {
        all.push(QueryError::NoSession { why });
    }
    let seen: BTreeSet<usize> = all.iter().map(index).collect();
    assert_eq!(
        seen,
        (0..14).collect::<BTreeSet<_>>(),
        "a QueryError variant has no sample"
    );
    all
}

pub(super) fn proof_errors() -> Vec<ProofError> {
    fn index(e: &ProofError) -> usize {
        match e {
            ProofError::Malformed { .. } => 0,
            ProofError::OtherSpace { .. } => 1,
            ProofError::NoRecord => 2,
            ProofError::Question { .. } => 3,
            ProofError::AskerNotListed { .. } => 4,
            ProofError::Unrelated { .. } => 5,
            ProofError::Answer { .. } => 6,
            ProofError::ServerNotWriter { .. } => 7,
            ProofError::NotJudged { .. } => 8,
        }
    }
    let all = vec![
        ProofError::Malformed {
            why: "short".into(),
        },
        ProofError::OtherSpace {
            proof: n("/p/32=data/a"),
            held: n("/p/32=data/b"),
        },
        ProofError::NoRecord,
        ProofError::Question {
            why: "signature".into(),
        },
        ProofError::AskerNotListed {
            asker: n("/a/d"),
            why: "removed".into(),
        },
        ProofError::Unrelated {
            why: "other query".into(),
        },
        ProofError::Answer {
            why: "signature".into(),
        },
        ProofError::ServerNotWriter {
            server: n("/p/d"),
            why: "reader".into(),
        },
        ProofError::NotJudged {
            why: "no certificate".into(),
        },
    ];
    let seen: BTreeSet<usize> = all.iter().map(index).collect();
    assert_eq!(
        seen,
        (0..9).collect::<BTreeSet<_>>(),
        "a ProofError variant has no sample"
    );
    all
}

// -- The acceptance test ------------------------------------------------------------------------

#[test]
fn every_heap_emit_serve_query_proof_error_round_trips_with_text_and_next() {
    let mut count = 0;
    for e in heap_errors() {
        let Failure::Heap(back) = across(Refused::from_heap(1, &e)).failure() else {
            panic!("{e:?} did not come back a HeapError");
        };
        assert_eq!(back.to_string(), e.to_string());
        assert_eq!(back.next(), e.next());
        assert_eq!(back, e, "the typed fields");
        count += 1;
    }
    for e in emit_errors() {
        let Failure::Emit(back) = across(Refused::from_emit(1, &e)).failure() else {
            panic!("{e:?} did not come back an EmitError");
        };
        assert_eq!(back.to_string(), e.to_string());
        assert_eq!(back.next(), e.next());
        assert_eq!(back, e, "the typed fields");
        count += 1;
    }
    for e in serve_errors() {
        let Failure::Serve(back) = across(Refused::from_serve(1, &e)).failure() else {
            panic!("{e:?} did not come back a ServeError");
        };
        assert_eq!(back.to_string(), e.to_string());
        assert_eq!(back.next(), e.next());
        assert_eq!(back, e, "the typed fields");
        count += 1;
    }
    for e in query_errors() {
        let Failure::Query(back) = across(Refused::from_query(1, &e)).failure() else {
            panic!("{e:?} did not come back a QueryError");
        };
        assert_eq!(back.to_string(), e.to_string());
        assert_eq!(back.next(), e.next());
        match (&back, &e) {
            // The first stated exception: the setup's refusal is rebuilt from its text and next
            // step, as `ChanError::Holder`.
            (QueryError::NoSession { why: rebuilt }, QueryError::NoSession { why: sent }) => {
                assert_eq!(
                    rebuilt,
                    &ChanError::Holder {
                        text: sent.to_string(),
                        next: sent.next()
                    }
                );
            }
            _ => assert_eq!(back, e, "the typed fields"),
        }
        count += 1;
    }
    for e in proof_errors() {
        let Failure::Proof(back) = across(Refused::from_proof(1, &e)).failure() else {
            panic!("{e:?} did not come back a ProofError");
        };
        assert_eq!(back.to_string(), e.to_string());
        assert_eq!(back.next(), e.next());
        assert_eq!(back, e, "the typed fields");
        count += 1;
    }
    // 21 HeapError, 30 EmitError (6 + 2 for each of the 15 whats... see `WHATS`), 5, 41 and 9.
    assert!(count > 100, "{count}");
}

#[test]
fn not_allowed_comes_back_naming_the_right_it_refused() {
    for refused in [
        crate::Access::Read,
        crate::Access::Write,
        crate::Access::Own,
    ] {
        let e = HeapError::NotAllowed {
            space: n("/p/32=data/s"),
            refused,
            why: "the person has not allowed it".into(),
        };
        let Failure::Heap(back) = across(Refused::from_heap(1, &e)).failure() else {
            panic!("not a heap error");
        };
        assert_eq!(back, e, "{refused:?} crosses as itself");
    }
}

#[test]
fn the_reason_numbers_are_the_registry_of_7_5() {
    let heap = heap_errors();
    let by = |e: &HeapError| Refused::from_heap(1, e).reason;
    assert_eq!(by(&heap[0]), 1);
    assert_eq!(by(&heap[1]), 2);
    assert_eq!(by(&heap[2]), 3);
    assert_eq!(by(&heap[3]), 4);
    assert_eq!(by(&heap[4]), 5);
    assert_eq!(by(&heap[5]), 6);
    assert_eq!(by(&heap[6]), 7);
    assert_eq!(by(&heap[10]), 8, "Refused");
    assert_eq!(by(&heap[7]), 9);
    assert_eq!(by(&heap[8]), 10);
    assert_eq!(by(&heap[9]), 11, "HalfHandedOver");
    let intro = heap
        .iter()
        .find(|e| matches!(e, HeapError::Introduction { .. }))
        .unwrap();
    assert_eq!(by(intro), 12, "Introduction");
    let emit = |e: EmitError| Refused::from_emit(1, &e).reason;
    assert_eq!(
        emit(EmitError::NotWriter {
            space: n("/s"),
            why: String::new()
        }),
        16
    );
    assert_eq!(
        emit(EmitError::NotReady {
            space: n("/s"),
            why: String::new()
        }),
        17
    );
    assert_eq!(
        emit(EmitError::TooLarge {
            what: WHATS[0],
            size: 1,
            max: 0
        }),
        18
    );
    assert_eq!(
        emit(EmitError::Congested {
            retry_after: Duration::ZERO
        }),
        19
    );
    assert_eq!(emit(EmitError::NoStream { what: WHATS[0] }), 20);
    assert_eq!(emit(EmitError::FixRequest { why: String::new() }), 21);
    assert_eq!(emit(EmitError::SequenceExhausted), 22);
    assert_eq!(
        emit(EmitError::Local {
            reason: String::new()
        }),
        23
    );
    let serve = |e: ServeError| Refused::from_serve(1, &e).reason;
    assert_eq!(
        serve(ServeError::NotWriter {
            space: n("/s"),
            why: String::new()
        }),
        32
    );
    assert_eq!(
        serve(ServeError::NotReady {
            space: n("/s"),
            why: String::new()
        }),
        33
    );
    assert_eq!(serve(ServeError::Overlap { existing: n("/s") }), 34);
    assert_eq!(serve(ServeError::TooMany { max: 1 }), 35);
    assert_eq!(serve(ServeError::BadPrefix { size: 2, max: 1 }), 36);
    // 48 to 61 in declared order.
    let query: Vec<u16> = query_errors()
        .iter()
        .map(|e| Refused::from_query(1, e).reason)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    assert_eq!(query, (48..=61).collect::<Vec<u16>>());
    let q = |e: QueryError| Refused::from_query(1, &e).reason;
    assert_eq!(q(QueryError::NoServer { path: n("/a") }), 48);
    assert_eq!(q(QueryError::NotListed), 49);
    assert_eq!(q(QueryError::NotServed { path: n("/a") }), 50);
    assert_eq!(q(QueryError::Busy), 51);
    assert_eq!(q(QueryError::NotYet), 52);
    assert_eq!(q(QueryError::Unreachable), 53);
    assert_eq!(
        q(QueryError::TooLarge {
            what: WHATS[0],
            max: 1
        }),
        54
    );
    assert_eq!(q(QueryError::AnswerTooLarge { size: 2, max: 1 }), 55);
    assert_eq!(q(QueryError::BadAnswer { why: String::new() }), 56);
    assert_eq!(q(QueryError::TooManyOutstanding), 57);
    assert_eq!(q(QueryError::NotWriter { device: n("/d") }), 58);
    assert_eq!(q(QueryError::NotReady { why: String::new() }), 59);
    assert_eq!(
        q(QueryError::NoSession {
            why: ChanError::Local {
                reason: String::new()
            }
        }),
        60
    );
    assert_eq!(q(QueryError::Congested), 61);
    // 64 to 72 in declared order.
    let proof: Vec<u16> = proof_errors()
        .iter()
        .map(|e| Refused::from_proof(1, e).reason)
        .collect();
    assert_eq!(proof, (64..=72).collect::<Vec<u16>>());
    // The attach layer's own.
    let attach = [
        (AttachReason::NotAttached, 128),
        (AttachReason::NotGranted, 129),
        (AttachReason::AuthorsFull, 130),
        (AttachReason::OpenRefused, 131),
        (AttachReason::TooMany, 132),
        (AttachReason::Busy, 133),
        (AttachReason::NotYours, 134),
        (AttachReason::Malformed, 135),
        (AttachReason::EpochStale, 136),
        (AttachReason::Rewind, 137),
        (AttachReason::SpanTooBig, 138),
        (AttachReason::ListRequired, 139),
        (AttachReason::ListDiffers, 140),
        (AttachReason::Rate, 141),
        (AttachReason::BadVersion, 142),
        (AttachReason::Closing, 143),
        (AttachReason::GrantWithdrawn, 144),
    ];
    assert_eq!(attach.len(), AttachReason::ALL.len());
    for (reason, number) in attach {
        assert_eq!(reason.number(), number);
        assert_eq!(AttachReason::from_number(number), Some(reason));
        assert!(AttachReason::ALL.contains(&reason));
    }
    assert_eq!(AttachReason::from_number(127), None);
    assert_eq!(AttachReason::from_number(145), None);
    let busy = Failure::Attach(AttachFailure {
        reason: AttachReason::Busy,
        next: NextStep::RetryLater,
        text: String::new(),
        retry_ms: None,
    });
    assert_eq!(busy.reason(), 133);
}

#[test]
fn an_attach_reason_crosses_with_its_words_next_step_and_retry() {
    for reason in AttachReason::ALL {
        let sent = Refused::attach(
            7,
            reason,
            NextStep::RetryLater,
            "the holder is busy: try again in 10 ms",
            Some(10),
        );
        assert_eq!(sent.reason, reason.number());
        match across(sent).failure() {
            Failure::Attach(f) => {
                assert_eq!(f.reason, reason);
                assert_eq!(f.next, NextStep::RetryLater);
                assert_eq!(f.text, "the holder is busy: try again in 10 ms");
                assert_eq!(f.retry_ms, Some(10));
            }
            other => panic!("{reason:?}: {other:?}"),
        }
    }
}

#[test]
fn a_reason_this_version_does_not_know_keeps_its_words_and_next_step() {
    for reason in [
        0u16, 11, 15, 24, 31, 37, 47, 62, 63, 73, 79, 80, 127, 145, 1000, 65_535,
    ] {
        let refused = Refused {
            req: 3,
            reason,
            next: NextStep::AskOwner,
            text: Some("a newer holder says: ask the owner".into()),
            retry_ms: None,
            detail: None,
        };
        match across(refused).failure() {
            Failure::Unknown(u) => {
                assert_eq!(u.reason, reason);
                assert_eq!(u.next, NextStep::AskOwner);
                assert_eq!(u.text, "a newer holder says: ask the owner");
            }
            other => panic!("{reason}: {other:?}"),
        }
    }
}

#[test]
fn a_detail_that_lacks_what_its_variant_needs_degrades_to_the_words_not_a_guess() {
    // Reason 1 is `Unavailable { name }` and this carries no name.
    let refused = Refused {
        req: 1,
        reason: 1,
        next: NextStep::RetryLater,
        text: Some("it is not held here".into()),
        retry_ms: None,
        detail: None,
    };
    match across(refused).failure() {
        Failure::Unknown(u) => {
            assert_eq!(
                (u.reason, u.next, u.text.as_str()),
                (1, NextStep::RetryLater, "it is not held here")
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn an_unknown_what_becomes_a_fix_request_with_the_words() {
    let sent = EmitError::TooLarge {
        what: WHATS[0],
        size: 10,
        max: 5,
    };
    let mut refused = Refused::from_emit(1, &sent);
    refused.text = Some("a new limit of a newer holder is over".into());
    refused.detail.as_mut().expect("a detail").what =
        Some("a limit this version never heard of".into());
    match across(refused).failure() {
        Failure::Emit(EmitError::FixRequest { why }) => {
            assert_eq!(why, "a new limit of a newer holder is over");
        }
        other => panic!("{other:?}"),
    }
    let mut refused = Refused::from_emit(1, &EmitError::NoStream { what: WHATS[0] });
    refused.text = Some("a stream this version cannot name".into());
    refused.detail.as_mut().expect("a detail").what = Some("nothing known".into());
    assert!(matches!(
        across(refused).failure(),
        Failure::Emit(EmitError::FixRequest { .. })
    ));
    // A query error has no variant for words: it keeps its next step with a generic limit.
    let mut refused = Refused::from_query(
        1,
        &QueryError::TooLarge {
            what: WHATS[0],
            max: 7,
        },
    );
    refused.detail.as_mut().expect("a detail").what = Some("nothing known".into());
    match across(refused).failure() {
        Failure::Query(e @ QueryError::TooLarge { max: 7, .. }) => {
            assert_eq!(e.next(), NextStep::FixRequest);
        }
        other => panic!("{other:?}"),
    }
}

/// Every `what: "…"` of an `EmitError::TooLarge`, `EmitError::NoStream` or `QueryError::TooLarge`
/// in the crate's sources, found by reading the sources.
fn whats_in_the_sources() -> BTreeSet<String> {
    fn files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("src is readable") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                files(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    /// The string literals of `src` from its start to the `}` that closes the literal it is in.
    fn literals(src: &str) -> Vec<String> {
        let (mut out, mut depth, mut chars) = (Vec::new(), 0i32, src.chars().peekable());
        while let Some(c) = chars.next() {
            match c {
                '{' => depth += 1,
                '}' => {
                    if depth == 0 {
                        break;
                    }
                    depth -= 1;
                }
                '"' => {
                    let mut s = String::new();
                    while let Some(c) = chars.next() {
                        match c {
                            '"' => break,
                            '\\' => match chars.next() {
                                // A line continuation: the newline and the next line's indent.
                                Some('\n') => {
                                    while chars.peek().is_some_and(|c| c.is_whitespace()) {
                                        chars.next();
                                    }
                                }
                                Some('"') => s.push('"'),
                                Some('\\') => s.push('\\'),
                                Some('n') => s.push('\n'),
                                other => panic!("an escape the scan does not know: {other:?}"),
                            },
                            c => s.push(c),
                        }
                    }
                    out.push(s);
                }
                _ => {}
            }
        }
        out
    }
    let mut paths = Vec::new();
    files(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut paths,
    );
    let mut found = BTreeSet::new();
    for path in paths {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        // Tests and this file's own samples construct errors with strings of their own.
        if name.ends_with("_tests.rs") || name == "tests.rs" || name == "error_map.rs" {
            continue;
        }
        let src = std::fs::read_to_string(&path).expect("a source file");
        // Skip `#[cfg(test)] mod tests { … }` at the end of a file.
        let src = src.split("#[cfg(test)]\nmod tests").next().unwrap_or(&src);
        for head in [
            "EmitError::TooLarge {",
            "EmitError::NoStream {",
            "QueryError::TooLarge {",
        ] {
            let mut rest = src;
            while let Some(at) = rest.find(head) {
                rest = &rest[at + head.len()..];
                // `{ what: … }` only: a pattern (`{ .. }`) names none.
                let body_end = rest.find('}').unwrap_or(rest.len());
                if !rest[..body_end].contains("what") {
                    continue;
                }
                let after = rest.find("what").map(|w| &rest[w + 4..]).unwrap_or("");
                let after = after.trim_start();
                assert!(
                    after.starts_with(':'),
                    "{}: a `what` that is not written as `what: …` (a variable?): intern its strings",
                    path.display()
                );
                let lits = literals(after.trim_start_matches(':'));
                assert!(
                    !lits.is_empty(),
                    "{}: `what` is not a string literal here: intern the strings it holds",
                    path.display()
                );
                found.extend(lits);
            }
        }
    }
    found
}

#[test]
fn the_whats_table_covers_every_static_str_of_emit_and_query_errors() {
    let found = whats_in_the_sources();
    assert!(
        found.len() >= 15,
        "the scan found only {}: {found:?}",
        found.len()
    );
    let table: BTreeSet<String> = WHATS.iter().map(|s| (*s).to_owned()).collect();
    let missing: Vec<&String> = found.difference(&table).collect();
    assert!(
        missing.is_empty(),
        "a `what` of an EmitError or QueryError is not in error_map::WHATS, so it would not \
         cross the link as itself: add it. Missing: {missing:#?}"
    );
    assert_eq!(table.len(), WHATS.len(), "WHATS lists a string twice");
    let stale: Vec<&String> = table.difference(&found).collect();
    assert!(
        stale.is_empty(),
        "error_map::WHATS holds a string no EmitError or QueryError carries any more: remove it. \
         Stale: {stale:#?}"
    );
}

#[test]
fn a_long_text_is_cut_at_a_character_boundary_and_still_crosses() {
    let why = "é".repeat(5000);
    let e = HeapError::BadRequest { why };
    let refused = across(Refused::from_heap(1, &e));
    let Failure::Heap(HeapError::BadRequest { why }) = refused.failure() else {
        panic!("not a BadRequest");
    };
    assert!(why.len() <= wire::TEXT_MAX && !why.is_empty());
    // What crosses is cleaned and cut (`text::words`: 1,024 characters, an ellipsis at the cut).
    assert!(why.chars().count() <= 1024, "{}", why.chars().count());
    assert!(why.chars().all(|c| c == 'é' || c == '…'));
    // A name of more components than fit is cut at a whole component.
    let long = Name::from_components((0..400).map(|i| {
        ndn_foundation_types::NameComponent::generic(Bytes::from(format!("component-{i}")))
    }));
    let e = HeapError::Unavailable { name: long.clone() };
    let Failure::Heap(HeapError::Unavailable { name }) =
        across(Refused::from_heap(1, &e)).failure()
    else {
        panic!("not Unavailable");
    };
    assert!(name.len() < long.len() && name.len() > 10);
    assert_eq!(&long.components()[..name.len()], name.components());
}

#[test]
fn notices_carry_a_refusal_and_a_query_error_and_rebuild_them() {
    for why in refusals() {
        let notice = NoticeBody::withdrawn(&id(), &why);
        let octets = Record::Notice(wire::NoticeRecord { req: 4, notice })
            .encode()
            .unwrap();
        let Some(Record::Notice(back)) = wire::decode(octets).unwrap() else {
            panic!("no notice")
        };
        assert_eq!(back.notice.withdrawal(), Some((id(), why)));
    }
    for e in query_errors() {
        let notice = NoticeBody::query_failed(&n("/p/d"), &e);
        let octets = Record::Notice(wire::NoticeRecord { req: 4, notice })
            .encode()
            .unwrap();
        let Some(Record::Notice(back)) = wire::decode(octets).unwrap() else {
            panic!("no notice")
        };
        let (server, rebuilt) = back.notice.query_failure().expect("a query failure");
        assert_eq!(server, n("/p/d"));
        assert_eq!(rebuilt.to_string(), e.to_string());
        assert_eq!(rebuilt.next(), e.next());
        if !matches!(e, QueryError::NoSession { .. }) {
            assert_eq!(rebuilt, e);
        }
    }
    assert_eq!(NoticeBody::CaughtUp.withdrawal(), None);
    assert_eq!(NoticeBody::CaughtUp.query_failure(), None);
}

#[test]
fn chan_error_holder_says_what_the_holder_said() {
    let e = ChanError::Holder {
        text: "the holder refused the setup".into(),
        next: NextStep::AskOwner,
    };
    assert_eq!(e.to_string(), "the holder refused the setup");
    assert_eq!(e.next(), NextStep::AskOwner);
    assert!(!e.retry());
    let retry = ChanError::Holder {
        text: "later".into(),
        next: NextStep::RetryLater,
    };
    assert!(retry.retry());
}

// -- What of `get`'s notices crosses ---------------------------------------------------------------

/// Every [`GetNotice`] under an exhaustive match: its index, and whether the wire carries it. A
/// variant added to the enum fails to compile here, so a new notice is decided, not defaulted.
fn notice_index(notice: &GetNotice) -> (usize, bool) {
    match notice {
        GetNotice::Lagged { .. } => (0, true),
        GetNotice::Withdrawn { .. } => (1, true),
        GetNotice::LiveEnded(_) => (2, false),
        GetNotice::AuthorEnded { .. } => (3, false),
        GetNotice::KeptEnded { .. } => (4, true),
        GetNotice::Retracted { .. } => (5, false),
        GetNotice::HeadsEnded { .. } => (6, true),
        GetNotice::Members(_) => (7, false),
        GetNotice::Epoch(_) => (8, false),
        GetNotice::Ready(_) => (9, false),
        GetNotice::EpochKey(_) => (10, false),
        GetNotice::Alert(_) => (11, false),
        GetNotice::HeadsCapped { .. } => (12, true),
        GetNotice::QueryFailed { .. } => (13, true),
        GetNotice::AnswersDone { .. } => (14, true),
        GetNotice::HolderChanged => (15, false),
        GetNotice::WithdrawalsMissed { .. } => (16, true),
    }
}

fn every_notice() -> Vec<GetNotice> {
    let query = query_errors()
        .into_iter()
        .find(|e| !matches!(e, QueryError::NoSession { .. }))
        .expect("a query error");
    vec![
        GetNotice::Lagged { missed: 3 },
        GetNotice::Withdrawn {
            id: id(),
            why: Refusal::NotMember,
        },
        GetNotice::LiveEnded(crate::LiveEnd::NoPath { why: "none".into() }),
        GetNotice::AuthorEnded {
            writer: n("/d"),
            slot: 1,
            reason: crate::EndReason::Closed,
        },
        GetNotice::KeptEnded { why: "gone".into() },
        GetNotice::Retracted {
            writer: n("/d"),
            slot: 0,
            from: 1,
            to: 2,
        },
        GetNotice::HeadsEnded {
            path: n("/p"),
            ids: vec![id()],
        },
        GetNotice::Members(Members {
            owner: n("/o"),
            writers: vec![n("/o")],
            readers: crate::Readers::Anyone,
        }),
        GetNotice::Epoch(None),
        GetNotice::Ready(true),
        GetNotice::EpochKey(true),
        GetNotice::Alert(Alert::StoreFailed { why: "disk".into() }),
        GetNotice::HeadsCapped {
            path: n("/p"),
            hidden: 5,
        },
        GetNotice::QueryFailed {
            server: n("/p/d"),
            why: query,
        },
        GetNotice::AnswersDone {
            asked: 6,
            answered: 1,
            refused: 2,
            failed: 1,
            silent: 1,
            not_asked: 1,
        },
        GetNotice::WithdrawalsMissed { missed: 7 },
        GetNotice::HolderChanged,
    ]
}

#[test]
fn holder_changed_and_every_local_notice_have_no_wire_form_and_the_rest_rebuild() {
    let all = every_notice();
    let indexes: BTreeSet<usize> = all.iter().map(|g| notice_index(g).0).collect();
    assert_eq!(indexes.len(), 17, "every variant is sampled once");
    for notice in &all {
        let (_, crosses) = notice_index(notice);
        let body = NoticeBody::of(notice);
        assert_eq!(body.is_some(), crosses, "{notice:?}");
        let Some(body) = body else { continue };
        let octets = Record::Notice(wire::NoticeRecord {
            req: 4,
            notice: body,
        })
        .encode()
        .unwrap();
        let Some(Record::Notice(back)) = wire::decode(octets).unwrap() else {
            panic!("no notice")
        };
        assert_eq!(
            back.notice.into_notice().unwrap().as_ref(),
            Some(notice),
            "a notice that crosses comes out as itself"
        );
    }
    // The one that says "the holder changed" is the app's own: no body maps to it.
    assert_eq!(NoticeBody::CaughtUp.into_notice().unwrap(), None);
    let wire_made: Vec<GetNotice> = [
        NoticeBody::Lagged { missed: 1 },
        NoticeBody::KeptEnded { why: "x".into() },
        NoticeBody::HeadsEnded {
            path: n("/p"),
            ids: vec![id()],
        },
        NoticeBody::HeadsCapped {
            path: n("/p"),
            hidden: 1,
        },
        NoticeBody::AnswersDone { counts: [1; 6] },
        NoticeBody::WithdrawalsMissed { missed: 1 },
    ]
    .into_iter()
    .filter_map(|b| b.into_notice().unwrap())
    .collect();
    assert!(
        !wire_made.contains(&GetNotice::HolderChanged),
        "no notice of the wire is HolderChanged"
    );
}

#[test]
fn a_notice_body_that_lacks_what_its_notice_needs_is_refused() {
    let bad = NoticeBody::Withdrawn {
        id: id(),
        why: wire::Verdict {
            number: 99,
            ..wire::Verdict::default()
        },
    };
    assert!(bad.into_notice().is_err());
}

// -- R9's reasons ---------------------------------------------------------------------------------

#[test]
fn the_registry_of_128_to_144_is_the_documents_and_r9s_end_reasons_sit_above_it() {
    // SHAPES-ATTACH §7.5: 128 to 144, each by name, and nothing between 145 and 159.
    let names = [
        "NotAttached",
        "NotGranted",
        "AuthorsFull",
        "OpenRefused",
        "TooMany",
        "Busy",
        "NotYours",
        "Malformed",
        "EpochStale",
        "Rewind",
        "SpanTooBig",
        "ListRequired",
        "ListDiffers",
        "Rate",
        "BadVersion",
        "Closing",
        "GrantWithdrawn",
    ];
    for (i, name) in names.iter().enumerate() {
        let reason = AttachReason::from_number(128 + i as u16).expect("assigned");
        assert_eq!(format!("{reason:?}"), *name);
    }
    for number in 145..=159 {
        assert_eq!(AttachReason::from_number(number), None);
        assert_eq!(EndReason::from_number(number), None);
    }
    // CKPT_REFUSED: SHAPES-RING §6.3's table, with `TooMany` (132) for n over 4,096 (row 3's
    // third reason), each with the next step of its row.
    let ckpt = [
        (CkptReason::NotYours, 134, NextStep::FixRequest),
        (CkptReason::Malformed, 135, NextStep::FixRequest),
        (CkptReason::EpochStale, 136, NextStep::FixLocal),
        (CkptReason::Rewind, 137, NextStep::FixLocal),
        (CkptReason::SpanTooBig, 138, NextStep::FixLocal),
        (CkptReason::TooMany, 132, NextStep::FixLocal),
        (CkptReason::ListRequired, 139, NextStep::FixLocal),
        (CkptReason::ListDiffers, 140, NextStep::FixLocal),
        (CkptReason::Rate, 141, NextStep::RetryLater),
    ];
    assert_eq!(CkptReason::ALL.len(), ckpt.len());
    for (reason, number, next) in ckpt {
        assert_eq!(reason.number(), number);
        assert_eq!(reason.attach().number(), number);
        assert_eq!(CkptReason::from_number(number), Some(reason));
        assert_eq!(reason.next(), next);
        assert!(CkptReason::ALL.contains(&reason));
    }
    assert_eq!(CkptReason::from_number(133), None);
    assert_eq!(CkptReason::from_number(142), None);
    // CHAN_END and READ_END: the two the registry already has (143, 144) and five of R9's own
    // at 160 and up.
    let end = [
        (EndReason::Closing, 143, NextStep::RetryLater, true, true),
        (
            EndReason::GrantWithdrawn,
            144,
            NextStep::AskOwner,
            true,
            true,
        ),
        (EndReason::TrustMoved, 160, NextStep::AskOwner, true, true),
        (
            EndReason::WriterDropped,
            161,
            NextStep::AskOwner,
            true,
            false,
        ),
        (EndReason::SenderGone, 162, NextStep::None, false, true),
        (EndReason::StandingLost, 163, NextStep::None, false, true),
        (
            EndReason::KeyRotationEnded,
            164,
            NextStep::RetryLater,
            false,
            true,
        ),
        (EndReason::WitnessLied, 165, NextStep::FixLocal, true, false),
    ];
    assert_eq!(EndReason::ALL.len(), end.len());
    for (reason, number, next, in_chan_end, in_read_end) in end {
        assert_eq!(reason.number(), number);
        assert_eq!(EndReason::from_number(number), Some(reason));
        assert_eq!(reason.next(), next);
        assert_eq!(reason.in_chan_end(), in_chan_end, "{reason:?}");
        assert_eq!(reason.in_read_end(), in_read_end, "{reason:?}");
    }
    assert_eq!(EndReason::from_number(166), None);
    assert_eq!(EndReason::from_number(142), None);
    // One registry: no number is two reasons.
    let mut numbers: Vec<u16> = AttachReason::ALL.iter().map(|r| r.number()).collect();
    numbers.extend(
        EndReason::ALL
            .iter()
            .map(|r| r.number())
            .filter(|n| *n >= 160),
    );
    let set: BTreeSet<u16> = numbers.iter().copied().collect();
    assert_eq!(set.len(), numbers.len());
    // The two reasons the end set takes from the attach table are that table's.
    assert_eq!(EndReason::Closing.number(), AttachReason::Closing.number());
    assert_eq!(
        EndReason::GrantWithdrawn.number(),
        AttachReason::GrantWithdrawn.number()
    );
}

// -- R34: an introduction refused for good -------------------------------------------------------

#[test]
fn every_introduction_refusal_crosses_as_itself_with_ask_owner() {
    for code in crate::IntroRefused::ALL {
        let e = HeapError::Introduction {
            code,
            why: "ask the inviter for a new code".into(),
        };
        let r = across(Refused::from_heap(4, &e));
        assert_eq!(r.reason, super::error_map::INTRODUCTION);
        assert_eq!(r.next, NextStep::AskOwner);
        let Failure::Heap(back) = r.failure() else {
            panic!("{code:?} comes back as a HeapError");
        };
        assert_eq!(back, e, "{code:?} crosses as itself");
        assert_eq!(back.to_string(), e.to_string());
        assert_eq!(crate::IntroRefused::from_word(code.word()), Some(code));
    }
}

/// What a hostile holder could send as an introduction's refusal; `None` when it cannot even be
/// encoded.
fn decoded(r: Refused) -> Option<Result<Record, wire::WireError>> {
    let octets = Record::Refused(r).encode().ok()?;
    Some(wire::decode(octets).map(|r| r.expect("not skipped")))
}

fn intro_refused(next: NextStep, what: Option<&str>, text: Option<String>) -> Refused {
    let detail = wire::Detail {
        what: what.map(str::to_owned),
        text,
        ..wire::Detail::default()
    };
    Refused {
        req: 1,
        reason: super::error_map::INTRODUCTION,
        next,
        text: Some("the introduction is refused".into()),
        retry_ms: None,
        detail: (detail != wire::Detail::default()).then(|| Box::new(detail)),
    }
}

#[test]
fn a_hostile_introduction_refusal_is_a_decode_error_never_an_unknown_failure() {
    let words = || Some("ask the inviter for a new code".to_owned());
    let refused_to_decode = |r: Refused, what: &str| match decoded(r) {
        Some(Err(e)) => {
            let said = e.to_string();
            assert!(said.contains("introduction"), "{what}: {said}");
            // The words are true: a bad record of the holder's closes the whole link.
            assert!(said.contains("the link is closed"), "{what}: {said}");
            assert!(said.contains("update"), "{what} says what to do: {said}");
        }
        other => panic!("{what} must not decode: {other:?}"),
    };
    refused_to_decode(
        intro_refused(NextStep::AskOwner, Some("stolen"), words()),
        "an unknown code",
    );
    refused_to_decode(intro_refused(NextStep::AskOwner, None, words()), "no code");
    refused_to_decode(
        intro_refused(NextStep::RetryLater, Some("used"), words()),
        "another class",
    );
    refused_to_decode(
        intro_refused(NextStep::AskOwner, Some("used"), None),
        "no words",
    );
    refused_to_decode(
        intro_refused(NextStep::AskOwner, Some("used"), Some(String::new())),
        "empty words",
    );
    refused_to_decode(
        intro_refused(NextStep::AskOwner, Some("used"), Some(" \u{7}\t ".into())),
        "words that are only blanks and controls",
    );
    refused_to_decode(intro_refused(NextStep::AskOwner, None, None), "no detail");
    // Words over the bound do not cross: refused as they are written or as they are read.
    let long = "w".repeat(super::wire::TEXT_MAX + 1);
    assert!(
        !matches!(
            decoded(intro_refused(NextStep::AskOwner, Some("used"), Some(long))),
            Some(Ok(_))
        ),
        "words over TEXT_MAX are refused"
    );
    // The well-formed one decodes.
    assert!(matches!(
        decoded(intro_refused(NextStep::AskOwner, Some("used"), words())),
        Some(Ok(Record::Refused(_)))
    ));
}

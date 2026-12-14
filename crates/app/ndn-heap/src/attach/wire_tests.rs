//! The attach codec: every record's octets pinned by hand-derived vectors, the limits, the
//! schema rules and the registry (`SHAPES-ATTACH.md` §7, with §11 applied).

use std::time::Duration;

use bytes::Bytes;
use ndn_foundation_types::Name;

use super::auth::{AppGrant, InviteRole, KnownBy, OfferRequest, Right};
use super::link::{AttachLink, RECORD_MAX};
use super::r9_wire_tests::r9_goldens;
use super::test_kit::pair;
use super::wire::{self, *};
use crate::chan::alloc_probe::count_large_allocations;
use crate::wire::EpochId;
use crate::{
    AppRefusal, Ask, EntryId, Heads, Members, MembersChange, NextStep, ProvenAnswer, PutOne,
    QueryId, QueryPath, Readers, Reply as AppReply, Targets, Timestamp, VerifiedAnswer, Via,
};

pub(super) fn n(uri: &str) -> Name {
    uri.parse().expect("a valid name")
}

/// Octets from hex, whitespace ignored.
pub(super) fn hx(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert!(
        digits.len().is_multiple_of(2),
        "odd number of hex digits in {s:?}"
    );
    digits
        .chunks(2)
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).expect("hex"))
        .collect()
}

pub(super) fn hex(b: &[u8]) -> String {
    b.iter()
        .map(|x| format!("{x:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// A TLV built the long way, for the structural tests (the golden vectors are literal).
pub(super) fn tlv(ty: u64, value: &[u8]) -> Vec<u8> {
    fn vn(v: usize) -> Vec<u8> {
        if v < 253 {
            vec![v as u8]
        } else if v <= 0xFFFF {
            vec![0xFD, (v >> 8) as u8, v as u8]
        } else {
            vec![
                0xFE,
                (v >> 24) as u8,
                (v >> 16) as u8,
                (v >> 8) as u8,
                v as u8,
            ]
        }
    }
    let mut out = vn(ty as usize);
    out.extend(vn(value.len()));
    out.extend_from_slice(value);
    out
}

fn entry() -> EntryId {
    EntryId {
        device: n("/d"),
        seq: 2,
        digest: [0xAB; 32],
    }
}

/// `A_ENTRY` for `entry()`: the `ENTRY_REF` of heap.md §3.3 under `A_ENTRY` 0x07DD.
fn e() -> String {
    format!(
        "FD07DD 2E 07 03 08 01 64 FD060B 01 02 FD060D 20 {}",
        "AB".repeat(32)
    )
}

const REQ1: &str = "FD0721 01 01";
const SPACE: &str = "FD0727 03 08 01 73";
const PATH: &str = "FD07DF 03 08 01 6B";
const VAL_HI: &str = "FD07E1 02 68 69";
const BY_P: &str = "FD07E7 03 08 01 70";
const WR_PD: &str = "FD07E9 06 08 01 70 08 01 64";
const PERSON_P: &str = "FD07CB 03 08 01 70";
const GRANT: &str = "FD07D3 16 81 02 65 64 83 01 01 85 0A FD0727 03 08 01 73 81 01 02 89 01 05";
const GRANT2: &str = "FD07D3 0E 81 01 78 83 01 02 87 00 89 04 00 01 00 00";

fn grant() -> AppGrant {
    AppGrant {
        app: "ed".into(),
        known_by: KnownBy::Claimed,
        spaces: vec![(n("/s"), Right::Write)],
        prefixes: vec![],
        witness: false,
        generation: 5,
    }
}

fn grant2() -> AppGrant {
    AppGrant {
        app: "x".into(),
        known_by: KnownBy::Flatpak,
        spaces: vec![],
        prefixes: vec![],
        witness: true,
        generation: 65_536,
    }
}

fn item() -> WireItem {
    WireItem {
        path: n("/k"),
        value: Value::Inline(Bytes::from_static(b"hi")),
        by: n("/p"),
        writer: n("/p/d"),
        id: entry(),
        winner: true,
        supersedes: vec![entry()],
        heads: 1,
    }
}

fn item_hex() -> String {
    format!(
        "FD07E5 86 {PATH} {VAL_HI} {BY_P} {WR_PD} {} 83 00 85 32 {}",
        e(),
        e()
    )
}

fn answer() -> WireAnswer {
    WireAnswer {
        path: n("/k"),
        value: Bytes::from_static(b"ok"),
        by: n("/p"),
        writer: n("/p/d"),
        query: QueryId(1),
        via: Via::Signed,
        refusal: None,
        proof: None,
    }
}

fn ask() -> Ask {
    Ask {
        query: Bytes::from_static(b"q"),
        targets: Targets::Serving,
        via: QueryPath::Auto,
        deadline: Duration::from_millis(3000),
        answer_max: 4096,
        proof: false,
    }
}

fn verified(answer: ProvenAnswer) -> VerifiedAnswer {
    VerifiedAnswer {
        space: n("/s"),
        query: QueryId(1),
        asker: n("/a"),
        asker_device: n("/a/d"),
        server_person: n("/p"),
        server: n("/p/d"),
        path: None,
        query_bytes: None,
        signed_at: Timestamp(1000),
        answer,
    }
}

const VERIFIED_HEAD: &str = "81 03 08 01 73 83 01 01 85 03 08 01 61 87 06 08 01 61 08 01 64 \
                             89 03 08 01 70 8B 06 08 01 70 08 01 64";

fn notice(body: NoticeBody) -> Record {
    Record::Notice(NoticeRecord {
        req: 1,
        notice: body,
    })
}

fn state_a() -> SpaceStateBody {
    SpaceStateBody {
        members: Members {
            owner: n("/p"),
            writers: vec![n("/p")],
            readers: Readers::Anyone,
        },
        members_known: true,
        ready: true,
        holds_epoch_key: true,
        epoch: Some((
            EpochId {
                creator: n("/d"),
                seq: 2,
            },
            true,
        )),
        owner_device: Ok(()),
        started_unclean: false,
        rolled_back: false,
        rollbacks: 0,
        writer: true,
        right: Right::Own,
    }
}

fn state_b() -> SpaceStateBody {
    SpaceStateBody {
        members: Members {
            owner: n("/p"),
            writers: vec![n("/p"), n("/q")],
            readers: Readers::Persons(vec![n("/r")]),
        },
        members_known: false,
        ready: false,
        holds_epoch_key: false,
        epoch: None,
        owner_device: Err("no".into()),
        started_unclean: true,
        rolled_back: true,
        rollbacks: 3,
        writer: false,
        right: Right::Read,
    }
}

/// Every record of the attach block, each body and each group at least once, with the octets
/// derived by hand from SHAPES-ATTACH §7.2 to §7.4 (not from the encoder).
fn goldens() -> Vec<(&'static str, Record, String)> {
    let counts = "95 18 00000001 00000002 00000003 00000004 00000005 00000006";
    vec![
        (
            "hello",
            Record::Hello(Hello {
                req: 1,
                app: "ed".into(),
                version: 1,
                agent: false,
            }),
            format!("FD0781 10 {REQ1} FD07C7 02 65 64 FD07C9 01 01"),
        ),
        (
            "hello from the agent program",
            Record::Hello(Hello {
                req: 1,
                app: "ed".into(),
                version: 1,
                agent: true,
            }),
            format!("FD0781 17 {REQ1} FD07C7 02 65 64 FD07C9 01 01 FD07D5 03 81 01 01"),
        ),
        (
            "welcome",
            Record::Welcome(Welcome {
                req: 1,
                person: n("/p"),
                device: n("/p/d"),
                holder: Holder {
                    kind: HolderKind::App,
                    pid: 300,
                    grace_ms: 0,
                },
                grant: grant(),
            }),
            format!(
                "FD0783 3B {REQ1} {PERSON_P} FD07CD 06 08 01 70 08 01 64 \
                 FD07CF 07 81 01 02 82 02 01 2C {GRANT}"
            ),
        ),
        (
            "welcome, agent holder with a grace, flatpak grant with witness",
            Record::Welcome(Welcome {
                req: 1,
                person: n("/p"),
                device: n("/p/d"),
                holder: Holder {
                    kind: HolderKind::Agent,
                    pid: 7,
                    grace_ms: 1500,
                },
                grant: grant2(),
            }),
            format!(
                "FD0783 36 {REQ1} {PERSON_P} FD07CD 06 08 01 70 08 01 64 \
                 FD07CF 0A 81 01 01 82 01 07 84 02 05 DC {GRANT2}"
            ),
        ),
        (
            "refused with a text and a retry",
            Record::Refused(Refused {
                req: 1,
                reason: 133,
                next: NextStep::RetryLater,
                text: Some("busy".into()),
                retry_ms: Some(10),
                detail: None,
            }),
            format!(
                "FD0785 1C {REQ1} FD0749 01 85 FD07DB 01 01 FD0728 04 62 75 73 79 FD072A 01 0A"
            ),
        ),
        (
            "refused with a name",
            Record::Refused(Refused {
                req: 1,
                reason: 1,
                next: NextStep::RetryLater,
                text: None,
                retry_ms: None,
                detail: Some(Box::new(Detail {
                    name: Some(n("/n")),
                    ..Detail::default()
                })),
            }),
            format!("FD0785 18 {REQ1} FD0749 01 01 FD07DB 01 01 FD07D7 05 81 03 08 01 6E"),
        ),
        (
            "refused with every field of a detail",
            Record::Refused(Refused {
                req: 1,
                reason: 8,
                next: NextStep::AskOwner,
                text: None,
                retry_ms: None,
                detail: Some(Box::new(Detail {
                    name: Some(n("/n")),
                    space: Some(n("/s")),
                    limit: Some(2),
                    size: Some(3),
                    max: Some(4),
                    what: Some("w".into()),
                    retry_after_ms: Some(100),
                    verdict: Some(Verdict {
                        number: 2,
                        not_after: Some(5),
                        now: Some(6),
                        ..Verdict::default()
                    }),
                    missed: Some(9),
                    hidden: Some(7),
                    counts: Some([1, 2, 3, 4, 5, 6]),
                    path: Some(n("/k")),
                    entries: vec![entry()],
                    writer: Some(n("/w")),
                    text: Some("t".into()),
                })),
            }),
            format!(
                "FD0785 9C {REQ1} FD0749 01 08 FD07DB 01 02 FD07D7 89 \
                 81 03 08 01 6E 83 03 08 01 73 85 01 02 87 01 03 89 01 04 8B 01 77 8D 01 64 \
                 8F 09 81 01 02 87 01 05 89 01 06 91 01 09 93 01 07 {counts} {PATH} {} \
                 FD07E9 03 08 01 77 FD0728 01 74",
                e()
            ),
        ),
        (
            "done",
            Record::Done(Done {
                req: 1,
                entry: None,
                open: None,
            }),
            format!("FD0787 05 {REQ1}"),
        ),
        (
            "done with an entry",
            Record::Done(Done {
                req: 1,
                entry: Some(entry()),
                open: None,
            }),
            format!("FD0787 37 {REQ1} {}", e()),
        ),
        (
            "done with the open heads of a merge",
            Record::Done(Done {
                req: 1,
                entry: Some(entry()),
                open: Some(vec![entry()]),
            }),
            format!("FD0787 6F {REQ1} {} FD07D5 34 81 32 {}", e(), e()),
        ),
        (
            "done with a merge that left one head",
            Record::Done(Done {
                req: 1,
                entry: None,
                open: Some(vec![]),
            }),
            format!("FD0787 0B {REQ1} FD07D5 02 81 00"),
        ),
        (
            "grant changed",
            Record::GrantChanged(GrantChanged { grant: grant() }),
            format!("FD0789 1A {GRANT}"),
        ),
        (
            "grant changed, flatpak with witness",
            Record::GrantChanged(GrantChanged { grant: grant2() }),
            format!("FD0789 12 {GRANT2}"),
        ),
        (
            "grant changed, with a right on a name prefix",
            Record::GrantChanged(GrantChanged {
                grant: AppGrant {
                    prefixes: vec![(n("/a"), Right::Write)],
                    ..grant2()
                },
            }),
            "FD0789 1C FD07D3 18 81 01 78 83 01 02 8C 08 81 01 02 83 03 08 01 61 87 00 \
             89 04 00 01 00 00"
                .into(),
        ),
        ("holder leaving", Record::HolderLeaving, "FD078B 00".into()),
        ("bye", Record::Bye, "FD078D 00".into()),
        (
            "put",
            Record::Put(Put {
                req: 1,
                space: n("/s"),
                path: n("/k"),
                value: Value::Inline(Bytes::from_static(b"hi")),
                durable: None,
                merged: None,
                pieces: false,
            }),
            format!("FD078F 19 {REQ1} {SPACE} {PATH} {VAL_HI}"),
        ),
        (
            "put of a removal",
            Record::Put(Put {
                req: 1,
                space: n("/s"),
                path: n("/k"),
                value: Value::Inline(Bytes::new()),
                durable: None,
                merged: None,
                pieces: false,
            }),
            format!("FD078F 17 {REQ1} {SPACE} {PATH} FD07E1 00"),
        ),
        (
            "put of a blob",
            Record::Put(Put {
                req: 1,
                space: n("/s"),
                path: n("/k"),
                value: Value::Blob(200_000),
                durable: None,
                merged: None,
                pieces: false,
            }),
            format!("FD078F 1B {REQ1} {SPACE} {PATH} FD07E3 04 00 03 0D 40"),
        ),
        (
            "put, not durable, merged with a head",
            Record::Put(Put {
                req: 1,
                space: n("/s"),
                path: n("/k"),
                value: Value::Inline(Bytes::from_static(b"hi")),
                durable: Some(false),
                merged: Some(vec![entry()]),
                pieces: false,
            }),
            format!(
                "FD078F 54 {REQ1} {SPACE} {PATH} {VAL_HI} FD07D5 37 81 01 02 83 32 {}",
                e()
            ),
        ),
        (
            "put, durable, a merge of no heads",
            Record::Put(Put {
                req: 1,
                space: n("/s"),
                path: n("/k"),
                value: Value::Inline(Bytes::from_static(b"hi")),
                durable: Some(true),
                merged: Some(vec![]),
                pieces: false,
            }),
            format!("FD078F 22 {REQ1} {SPACE} {PATH} {VAL_HI} FD07D5 05 81 01 01 83 00"),
        ),
        (
            "put many, a merge and a removal",
            Record::PutMany(PutMany {
                req: 1,
                space: n("/s"),
                puts: vec![
                    PutOne {
                        path: n("/k"),
                        bytes: Bytes::from_static(b"hi"),
                        merged: Some(vec![entry()]),
                    },
                    PutOne {
                        path: n("/l"),
                        bytes: Bytes::new(),
                        merged: None,
                    },
                ],
            }),
            format!(
                "FD075B 60 {REQ1} {SPACE} FD07D5 50 81 41 {PATH} {VAL_HI} 81 00 {} \
                 81 0B FD07DF 03 08 01 6C FD07E1 00",
                e()
            ),
        ),
        (
            "kept",
            Record::Kept(Kept {
                req: 1,
                space: n("/s"),
                path: n("/k"),
                all: false,
            }),
            format!("FD0793 13 {REQ1} {SPACE} {PATH}"),
        ),
        (
            "kept, all heads",
            Record::Kept(Kept {
                req: 1,
                space: n("/s"),
                path: n("/k"),
                all: true,
            }),
            format!("FD0793 19 {REQ1} {SPACE} {PATH} FD07D5 02 81 00"),
        ),
        (
            "kept entry",
            Record::KeptEntry(KeptEntry {
                req: 1,
                space: n("/s"),
                path: n("/k"),
                id: entry(),
            }),
            format!("FD075D 45 {REQ1} {SPACE} {PATH} {}", e()),
        ),
        (
            "earlier",
            Record::Earlier(Earlier {
                req: 1,
                space: n("/s"),
                path: n("/k"),
                id: entry(),
            }),
            format!("FD075F 45 {REQ1} {SPACE} {PATH} {}", e()),
        ),
        (
            "forget entries",
            Record::Forget(Forget {
                req: 1,
                space: n("/s"),
                which: crate::space::Forget::Entries(vec![entry()]),
                allow_last_copy: false,
            }),
            format!("FD0761 3E {REQ1} {SPACE} {}", e()),
        ),
        (
            "forget entries, the last copy allowed",
            Record::Forget(Forget {
                req: 1,
                space: n("/s"),
                which: crate::space::Forget::Entries(vec![entry()]),
                allow_last_copy: true,
            }),
            format!("FD0761 44 {REQ1} {SPACE} {} FD07D5 02 85 00", e()),
        ),
        (
            "forget below a prefix",
            Record::Forget(Forget {
                req: 1,
                space: n("/s"),
                which: crate::space::Forget::Below {
                    path_prefix: n("/k"),
                    keep_last: 2,
                },
                allow_last_copy: true,
            }),
            format!("FD0761 1E {REQ1} {SPACE} {PATH} FD07D5 07 81 00 83 01 02 85 00"),
        ),
        (
            "forget below every path",
            Record::Forget(Forget {
                req: 1,
                space: n("/s"),
                which: crate::space::Forget::Below {
                    path_prefix: Name::root(),
                    keep_last: 0,
                },
                allow_last_copy: false,
            }),
            format!("FD0761 12 {REQ1} {SPACE} FD07D5 02 81 00"),
        ),
        (
            "forgotten",
            Record::Forgotten(Forgotten {
                req: 1,
                forgotten: crate::space::Forgotten {
                    entries: vec![entry()],
                    pieces: 4,
                    last_copy_risk: true,
                    more: true,
                },
            }),
            format!("FD0763 42 {REQ1} {} FD07D5 07 81 01 04 83 00 85 00", e()),
        ),
        (
            "put in pieces",
            Record::Put(Put {
                req: 1,
                space: n("/s"),
                path: n("/k"),
                value: Value::Inline(Bytes::from_static(b"hi")),
                durable: None,
                merged: None,
                pieces: true,
            }),
            format!("FD078F 1F {REQ1} {SPACE} {PATH} {VAL_HI} FD07D5 02 87 00"),
        ),
        (
            "kept is, a winner that supersedes a head, more follow",
            Record::KeptIs(KeptIs {
                req: 1,
                items: vec![item()],
                more: true,
            }),
            format!("FD0795 93 {REQ1} {} FD07D9 00", item_hex()),
        ),
        (
            "kept is, a removal",
            Record::KeptIs(KeptIs {
                req: 1,
                items: vec![WireItem {
                    value: Value::Inline(Bytes::new()),
                    winner: false,
                    supersedes: vec![],
                    ..item()
                }],
                more: false,
            }),
            format!(
                "FD0795 59 {REQ1} FD07E5 50 {PATH} FD07E1 00 {BY_P} {WR_PD} {} 81 00",
                e()
            ),
        ),
        (
            "kept is, a blob",
            Record::KeptIs(KeptIs {
                req: 1,
                items: vec![WireItem {
                    value: Value::Blob(131_072),
                    winner: false,
                    supersedes: vec![],
                    ..item()
                }],
                more: false,
            }),
            format!(
                "FD0795 5B {REQ1} FD07E5 52 {PATH} FD07E3 04 00 02 00 00 {BY_P} {WR_PD} {}",
                e()
            ),
        ),
        (
            "kept is, nothing",
            Record::KeptIs(KeptIs {
                req: 1,
                items: vec![],
                more: false,
            }),
            format!("FD0795 05 {REQ1}"),
        ),
        (
            "watch",
            Record::Watch(Watch {
                req: 1,
                space: n("/s"),
                path: n("/k"),
                below: false,
                heads: Heads::Winner,
                ask: None,
                no_kept: false,
            }),
            format!("FD0797 13 {REQ1} {SPACE} {PATH}"),
        ),
        (
            "watch below, all heads, asking the serving devices, without the kept part",
            Record::Watch(Watch {
                req: 1,
                space: n("/s"),
                path: n("/k"),
                below: true,
                heads: Heads::All,
                ask: Some(ask()),
                no_kept: true,
            }),
            format!(
                "FD0797 33 {REQ1} {SPACE} {PATH} FD07D5 1C 81 00 83 01 02 \
                 85 13 81 01 01 85 01 01 87 02 0B B8 89 02 10 00 FD07E1 01 71 87 00"
            ),
        ),
        (
            "watch asking named devices over the channel, with the proof",
            Record::Watch(Watch {
                req: 1,
                space: n("/s"),
                path: n("/k"),
                below: false,
                heads: Heads::Winner,
                ask: Some(Ask {
                    query: Bytes::new(),
                    targets: Targets::Devices(vec![n("/d")]),
                    via: QueryPath::Channel,
                    deadline: Duration::from_millis(1),
                    answer_max: 65_536,
                    proof: true,
                }),
                no_kept: false,
            }),
            format!(
                "FD0797 33 {REQ1} {SPACE} {PATH} FD07D5 1C \
                 85 1A 81 01 02 83 03 08 01 64 85 01 03 87 01 01 89 04 00 01 00 00 8B 00 FD07E1 00"
            ),
        ),
        (
            "watch asking the devices of a person, signed",
            Record::Watch(Watch {
                req: 1,
                space: n("/s"),
                path: n("/k"),
                below: false,
                heads: Heads::Winner,
                ask: Some(Ask {
                    query: Bytes::new(),
                    targets: Targets::Person(n("/p")),
                    via: QueryPath::Signed,
                    deadline: Duration::from_millis(10_000),
                    answer_max: 4096,
                    proof: false,
                }),
                no_kept: false,
            }),
            format!(
                "FD0797 30 {REQ1} {SPACE} {PATH} FD07D5 19 \
                 85 17 81 01 03 83 03 08 01 70 85 01 02 87 02 27 10 89 02 10 00 FD07E1 00"
            ),
        ),
        (
            "item of the kept part",
            Record::Item(ItemRecord {
                req: 1,
                item: ItemBody::Kept(item()),
            }),
            format!("FD0799 8F {REQ1} {}", item_hex()),
        ),
        (
            "item that is an answer",
            Record::Item(ItemRecord {
                req: 1,
                item: ItemBody::Answered(answer()),
            }),
            format!(
                "FD0799 2D {REQ1} FD07EB 24 {PATH} FD07E1 02 6F 6B {BY_P} {WR_PD} 81 01 01 83 01 01"
            ),
        ),
        (
            "item that is a refused sealed answer with a proof",
            Record::Item(ItemRecord {
                req: 1,
                item: ItemBody::Answered(WireAnswer {
                    value: Bytes::new(),
                    query: QueryId(0x100),
                    via: Via::Sealed,
                    refusal: Some(AppRefusal {
                        code: 7,
                        text: "x".into(),
                    }),
                    proof: Some(Bytes::from_static(&[0xDE, 0xAD])),
                    ..answer()
                }),
            }),
            format!(
                "FD0799 38 {REQ1} FD07EB 2F {PATH} FD07E1 00 {BY_P} {WR_PD} \
                 81 02 01 00 83 01 02 85 06 81 01 07 83 01 78 87 02 DE AD"
            ),
        ),
        (
            "notice 1: caught up",
            notice(NoticeBody::CaughtUp),
            format!("FD079B 0A {REQ1} FD07ED 01 01"),
        ),
        (
            "notice 2: withdrawn, not a member",
            notice(NoticeBody::Withdrawn {
                id: entry(),
                why: Verdict {
                    number: 3,
                    ..Verdict::default()
                },
            }),
            format!(
                "FD079B 45 {REQ1} FD07ED 01 02 FD07D7 37 8F 03 81 01 03 {}",
                e()
            ),
        ),
        (
            "notice 2: withdrawn, outside a cut",
            notice(NoticeBody::Withdrawn {
                id: entry(),
                why: Verdict {
                    number: 1,
                    device: Some(n("/d")),
                    keeps_to: Some(5),
                    ..Verdict::default()
                },
            }),
            format!(
                "FD079B 4D {REQ1} FD07ED 01 02 FD07D7 3F 8F 0B 81 01 01 83 03 08 01 64 85 01 05 {}",
                e()
            ),
        ),
        (
            "notice 3: lagged",
            notice(NoticeBody::Lagged { missed: 3 }),
            format!("FD079B 11 {REQ1} FD07ED 01 03 FD07D7 03 91 01 03"),
        ),
        (
            "notice 4: heads ended",
            notice(NoticeBody::HeadsEnded {
                path: n("/k"),
                ids: vec![entry()],
            }),
            format!("FD079B 47 {REQ1} FD07ED 01 04 FD07D7 39 {PATH} {}", e()),
        ),
        (
            "notice 5: kept ended",
            notice(NoticeBody::KeptEnded { why: "gone".into() }),
            format!("FD079B 16 {REQ1} FD07ED 01 05 FD07D7 08 FD0728 04 67 6F 6E 65"),
        ),
        (
            "notice 7: heads capped",
            notice(NoticeBody::HeadsCapped {
                path: n("/k"),
                hidden: 70,
            }),
            format!("FD079B 18 {REQ1} FD07ED 01 07 FD07D7 0A 93 01 46 {PATH}"),
        ),
        (
            "notice 8: query failed",
            notice(NoticeBody::QueryFailed {
                server: n("/p/d"),
                reason: 51,
                next: NextStep::RetryLater,
                detail: Box::default(),
            }),
            format!("FD079B 22 {REQ1} FD07ED 01 08 FD07D7 14 {WR_PD} FD0749 01 33 FD07DB 01 01"),
        ),
        (
            "notice 8: query failed with a text",
            notice(NoticeBody::QueryFailed {
                server: n("/p/d"),
                reason: 60,
                next: NextStep::FixRequest,
                detail: Box::new(Detail {
                    text: Some("x".into()),
                    ..Detail::default()
                }),
            }),
            format!(
                "FD079B 27 {REQ1} FD07ED 01 08 FD07D7 19 {WR_PD} FD0728 01 78 FD0749 01 3C FD07DB 01 06"
            ),
        ),
        (
            "notice 9: answers done",
            notice(NoticeBody::AnswersDone {
                counts: [1, 2, 3, 4, 5, 6],
            }),
            format!("FD079B 28 {REQ1} FD07ED 01 09 FD07D7 1A {counts}"),
        ),
        (
            "notice 10: withdrawals missed",
            notice(NoticeBody::WithdrawalsMissed { missed: 3 }),
            format!("FD079B 11 {REQ1} FD07ED 01 0A FD07D7 03 91 01 03"),
        ),
        (
            "unwatch",
            Record::Unwatch(Unwatch { req: 1 }),
            format!("FD079D 05 {REQ1}"),
        ),
        (
            "serve",
            Record::Serve(Serve {
                req: 1,
                space: n("/s"),
                prefix: n("/k"),
            }),
            format!("FD079F 13 {REQ1} {SPACE} {PATH}"),
        ),
        (
            "question",
            Record::Question(Question {
                req: 1,
                ticket: 9,
                path: n("/k"),
                query: Bytes::from_static(b"q"),
                by: n("/p"),
                writer: n("/p/d"),
                id: QueryId(0x0102_0304_0506_0708),
                via: Via::Sealed,
                deadline_ms: 250,
            }),
            format!(
                "FD07A1 3B {REQ1} FD07EF 01 09 {PATH} FD07E1 01 71 {BY_P} {WR_PD} \
                 FD07D5 10 81 08 01 02 03 04 05 06 07 08 83 01 02 85 01 FA"
            ),
        ),
        (
            "reply with an answer",
            Record::Reply(Reply {
                req: 1,
                ticket: 9,
                answer: AppReply::Answer(Bytes::from_static(b"ok")),
            }),
            format!("FD07A3 10 {REQ1} FD07EF 01 09 FD07E1 02 6F 6B"),
        ),
        (
            "reply with an empty answer",
            Record::Reply(Reply {
                req: 1,
                ticket: 9,
                answer: AppReply::Answer(Bytes::new()),
            }),
            format!("FD07A3 0E {REQ1} FD07EF 01 09 FD07E1 00"),
        ),
        (
            "reply with the app's refusal",
            Record::Reply(Reply {
                req: 1,
                ticket: 9,
                answer: AppReply::Refuse(AppRefusal {
                    code: 7,
                    text: "no".into(),
                }),
            }),
            format!("FD07A3 15 {REQ1} FD07EF 01 09 FD0749 01 07 FD0728 02 6E 6F"),
        ),
        (
            "reply that passes",
            Record::Reply(Reply {
                req: 1,
                ticket: 9,
                answer: AppReply::Pass,
            }),
            format!("FD07A3 0A {REQ1} FD07EF 01 09"),
        ),
        (
            "create",
            Record::Create(Create { req: 1, sharing: 2 }),
            format!("FD07A5 0A {REQ1} FD07F1 01 02"),
        ),
        (
            "space is",
            Record::SpaceIs(SpaceIs {
                req: 1,
                space: n("/s"),
            }),
            format!("FD07A7 0C {REQ1} {SPACE}"),
        ),
        (
            "invite with the holder's defaults",
            Record::Invite(Invite {
                req: 1,
                space: n("/s"),
                offer: OfferRequest::default(),
            }),
            format!("FD07A9 0C {REQ1} {SPACE}"),
        ),
        (
            "invite for a writer for an hour with five tries",
            Record::Invite(Invite {
                req: 1,
                space: n("/s"),
                offer: OfferRequest {
                    role: Some(InviteRole::Writer),
                    for_s: Some(3600),
                    tries: Some(5),
                },
            }),
            format!("FD07A9 1A {REQ1} {SPACE} FD07D5 0A 81 01 01 83 02 0E 10 85 01 05"),
        ),
        (
            "code is",
            Record::CodeIs(CodeIs {
                req: 1,
                code: "abcd".into(),
            }),
            format!("FD07AB 0D {REQ1} FD07F3 04 61 62 63 64"),
        ),
        (
            "join",
            Record::Join(Join {
                req: 1,
                code: "abcd".into(),
            }),
            format!("FD07AD 0D {REQ1} FD07F3 04 61 62 63 64"),
        ),
        (
            "spaces",
            Record::Spaces(Spaces { req: 1 }),
            format!("FD07B5 05 {REQ1}"),
        ),
        (
            "spaces are, more follow",
            Record::SpacesAre(SpacesAre {
                req: 1,
                spaces: vec![n("/s"), n("/t")],
                more: true,
            }),
            format!("FD07B7 17 {REQ1} {SPACE} FD0727 03 08 01 74 FD07D9 00"),
        ),
        (
            "open",
            Record::Open(Open {
                req: 1,
                space: n("/s"),
            }),
            format!("FD07B9 0C {REQ1} {SPACE}"),
        ),
        (
            "space state of an owner, every flag set",
            Record::SpaceState(SpaceState {
                space: n("/s"),
                state: state_a(),
            }),
            format!(
                "FD07BB 34 {SPACE} FD07D5 29 81 03 08 01 70 83 07 {PERSON_P} 87 00 89 00 8B 00 8D 00 \
                 8F 0A 81 03 08 01 64 83 01 02 85 00 91 00 9B 00 9D 01 03"
            ),
        ),
        (
            "space state of a reader whose owner device is not one",
            Record::SpaceState(SpaceState {
                space: n("/s"),
                state: state_b(),
            }),
            format!(
                "FD07BB 37 {SPACE} FD07D5 2C 81 03 08 01 70 83 0E {PERSON_P} FD07CB 03 08 01 71 \
                 85 07 FD07CB 03 08 01 72 92 02 6E 6F 95 00 97 00 99 01 03 9D 01 01"
            ),
        ),
        (
            "change",
            Record::Change(Change {
                req: 1,
                space: n("/s"),
                change: MembersChange {
                    add_writers: vec![n("/p")],
                    add_readers: vec![n("/q")],
                    remove: vec![n("/r")],
                },
            }),
            format!(
                "FD07BD 2B {REQ1} {SPACE} FD07D5 1B 81 07 {PERSON_P} 83 07 FD07CB 03 08 01 71 \
                 85 07 FD07CB 03 08 01 72"
            ),
        ),
        (
            "change of nothing",
            Record::Change(Change {
                req: 1,
                space: n("/s"),
                change: MembersChange::default(),
            }),
            format!("FD07BD 0C {REQ1} {SPACE}"),
        ),
        (
            "release",
            Record::Release(Release { space: n("/s") }),
            format!("FD07BF 07 {SPACE}"),
        ),
        (
            "unserve",
            Record::Unserve(Unserve { req: 1 }),
            format!("FD07C1 05 {REQ1}"),
        ),
        (
            "verify",
            Record::Verify(Verify {
                req: 1,
                space: n("/s"),
                proof: Bytes::from_static(&[0xAA, 0xBB, 0xCC]),
            }),
            format!("FD07C3 13 {REQ1} {SPACE} FD07E1 03 AA BB CC"),
        ),
        (
            "verified, answered",
            Record::Verified(Verified {
                req: 1,
                answer: verified(ProvenAnswer::Answered(Bytes::from_static(b"ok"))),
            }),
            format!(
                "FD07C5 38 {REQ1} FD07D5 2F {VERIFIED_HEAD} 91 02 03 E8 93 07 81 01 01 83 02 6F 6B"
            ),
        ),
        (
            "verified, refused, with the path and the query",
            Record::Verified(Verified {
                req: 1,
                answer: VerifiedAnswer {
                    path: Some(n("/k")),
                    query_bytes: Some(Bytes::from_static(b"q")),
                    ..verified(ProvenAnswer::Refused(AppRefusal {
                        code: 7,
                        text: "x".into(),
                    }))
                },
            }),
            format!(
                "FD07C5 42 {REQ1} FD07D5 39 {VERIFIED_HEAD} 8D 03 08 01 6B 8F 01 71 91 02 03 E8 \
                 93 09 81 01 02 85 01 07 87 01 78"
            ),
        ),
        (
            "verified, not served",
            Record::Verified(Verified {
                req: 1,
                answer: verified(ProvenAnswer::NotServed),
            }),
            format!("FD07C5 34 {REQ1} FD07D5 2B {VERIFIED_HEAD} 91 02 03 E8 93 03 81 01 03"),
        ),
        (
            "verified, too large",
            Record::Verified(Verified {
                req: 1,
                answer: verified(ProvenAnswer::TooLarge { max: 4096 }),
            }),
            format!(
                "FD07C5 38 {REQ1} FD07D5 2F {VERIFIED_HEAD} 91 02 03 E8 93 07 81 01 04 89 02 10 00"
            ),
        ),
        (
            "verified, sealed",
            Record::Verified(Verified {
                req: 1,
                answer: verified(ProvenAnswer::Sealed {
                    ciphertext: Bytes::from_static(&[0xCC, 0xDD]),
                }),
            }),
            format!(
                "FD07C5 38 {REQ1} FD07D5 2F {VERIFIED_HEAD} 91 02 03 E8 93 07 81 01 05 83 02 CC DD"
            ),
        ),
    ]
}

#[test]
fn every_record_round_trips_with_golden_octets() {
    let table = goldens();
    for (name, record, octets) in &table {
        let want = hx(octets);
        let got = record.encode().unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            hex(&got),
            hex(&want),
            "{name}: the encoder's octets are not the golden ones"
        );
        let back = wire::decode(Bytes::from(want.clone()))
            .unwrap_or_else(|e| panic!("{name}: {e}"))
            .unwrap_or_else(|| panic!("{name}: skipped"));
        assert_eq!(
            &back, record,
            "{name}: the decoder reads other than what was written"
        );
        assert_eq!(back.encode().unwrap(), want, "{name}: not stable");
    }
    // The registry is pinned: every record of the attach block has a vector, and the vector's type
    // is the record's number.
    for ty in R6_RECORDS {
        assert!(
            table.iter().any(|(_, _, octets)| {
                let b = hx(octets);
                b.len() >= 3 && b[0] == 0xFD && u64::from(u16::from_be_bytes([b[1], b[2]])) == ty
            }),
            "no golden vector for the record {ty:#06x}"
        );
    }
    assert_eq!(R6_RECORDS.len(), 31);
}

#[test]
fn the_golden_table_names_each_record_variant_once_at_least() {
    // An exhaustive match: a new variant of `Record` breaks the build here until it has a vector.
    fn index(r: &Record) -> usize {
        match r {
            Record::Hello(_) => 0,
            Record::Welcome(_) => 1,
            Record::Refused(_) => 2,
            Record::Done(_) => 3,
            Record::GrantChanged(_) => 4,
            Record::HolderLeaving => 5,
            Record::Bye => 6,
            Record::Put(_) => 7,
            Record::Kept(_) => 8,
            Record::KeptIs(_) => 9,
            Record::Watch(_) => 10,
            Record::Item(_) => 11,
            Record::Notice(_) => 12,
            Record::Unwatch(_) => 13,
            Record::Serve(_) => 14,
            Record::Question(_) => 15,
            Record::Reply(_) => 16,
            Record::Create(_) => 17,
            Record::SpaceIs(_) => 18,
            Record::Invite(_) => 19,
            Record::CodeIs(_) => 20,
            Record::Join(_) => 21,
            Record::Spaces(_) => 22,
            Record::SpacesAre(_) => 23,
            Record::Open(_) => 24,
            Record::SpaceState(_) => 25,
            Record::Change(_) => 26,
            Record::Release(_) => 27,
            Record::Unserve(_) => 28,
            Record::Verify(_) => 29,
            Record::Verified(_) => 30,
            Record::ChanOpen(_) => 31,
            Record::ChanOpened(_) => 32,
            Record::ChanStateAsk(_) => 33,
            Record::ChanState(_) => 34,
            Record::CkptSign(_) => 35,
            Record::CkptSigned(_) => 36,
            Record::CkptRefused(_) => 37,
            Record::ReceiverAdded(_) => 38,
            Record::Rekey(_) => 39,
            Record::ChanClose(_) => 40,
            Record::ChanEnd(_) => 41,
            Record::ReadOpen(_) => 42,
            Record::ReadOpened(_) => 43,
            Record::ReadRekey(_) => 44,
            Record::ReadEnd(_) => 45,
            Record::Evidence(_) => 46,
            Record::ReadClose(_) => 47,
            Record::PutMany(_) => 48,
            Record::KeptEntry(_) => 49,
            Record::Earlier(_) => 50,
            Record::Forget(_) => 51,
            Record::Forgotten(_) => 52,
        }
    }
    let mut seen = [false; 53];
    for (_, record, _) in goldens().into_iter().chain(r9_goldens()) {
        seen[index(&record)] = true;
    }
    assert!(
        seen.iter().all(|s| *s),
        "a record variant has no golden vector: {seen:?}"
    );
}

#[test]
fn a_record_over_131072_octets_is_refused_by_encode_and_decode() {
    // Two items of 112 KiB at most each: the record, not the value, is what goes over.
    let kept_is = |second: usize| {
        let big = |len: usize| WireItem {
            value: Value::Inline(Bytes::from(vec![7u8; len])),
            winner: false,
            supersedes: vec![],
            ..item()
        };
        Record::KeptIs(KeptIs {
            req: 1,
            items: vec![big(INLINE_MAX), big(second)],
            more: false,
        })
    };
    let base = kept_is(1000).encode().unwrap().len();
    let exact = 1000 + (RECORD_MAX - base);
    let at_limit = kept_is(exact)
        .encode()
        .expect("a record of exactly RECORD_MAX octets");
    assert_eq!(at_limit.len(), RECORD_MAX);
    assert!(wire::decode(at_limit.clone()).unwrap().is_some());

    match kept_is(exact + 1).encode() {
        Err(WireError::TooLarge { size, max, .. }) => {
            assert_eq!((size, max), (RECORD_MAX + 1, RECORD_MAX));
        }
        other => panic!("one octet over must be refused by encode: {other:?}"),
    }
    let mut over = at_limit.to_vec();
    over.push(0);
    assert!(matches!(
        wire::decode(Bytes::from(over)),
        Err(WireError::TooLarge { max, .. }) if max == RECORD_MAX
    ));
}

#[test]
fn an_unknown_odd_field_is_malformed_and_an_unknown_even_one_is_skipped() {
    let hello = Record::Hello(Hello {
        req: 1,
        app: "ed".into(),
        version: 1,
        agent: false,
    });
    let base = hx(&format!("{REQ1} FD07C7 02 65 64 FD07C9 01 01"));
    let with = |extra: &[u8]| {
        let mut content = base.clone();
        content.extend_from_slice(extra);
        Bytes::from(tlv(HELLO, &content))
    };
    // An even number nobody defines is skipped, and the record reads as before.
    let skipped = wire::decode(with(&tlv(0x07C8, b"future")))
        .unwrap()
        .unwrap();
    assert_eq!(skipped, hello);
    // An odd one nobody defines is malformed: the writer is newer than this reader.
    assert_eq!(
        wire::decode(with(&tlv(0x07F5, b""))),
        Err(WireError::UnknownCritical(0x07F5))
    );
    // The same inside a body and a group: an even one is skipped, an odd one is malformed.
    let body = |inner: &[u8]| {
        let mut content = base.clone();
        content.extend(tlv(A_BODY, inner));
        Bytes::from(tlv(HELLO, &content))
    };
    let mut ok = tlv(0x81, &[1]);
    ok.extend(tlv(0x88, b"future"));
    assert_eq!(
        wire::decode(body(&ok)).unwrap().unwrap(),
        Record::Hello(Hello {
            req: 1,
            app: "ed".into(),
            version: 1,
            agent: true
        })
    );
    let mut bad = tlv(0x81, &[1]);
    bad.extend(tlv(0xFB, b""));
    assert_eq!(
        wire::decode(body(&bad)),
        Err(WireError::UnknownCritical(0xFB))
    );
}

#[test]
fn a_field_not_in_the_records_schema_is_malformed_even_with_a_known_number() {
    // `A_PATH` is a registered field and HELLO has none.
    let hello = |extra: &[u8]| {
        let mut content = hx(&format!("{REQ1} FD07C7 02 65 64 FD07C9 01 01"));
        content.extend_from_slice(extra);
        Bytes::from(tlv(HELLO, &content))
    };
    assert!(matches!(
        wire::decode(hello(&hx(PATH))),
        Err(WireError::NotInSchema { field, .. }) if field == A_PATH
    ));
    // A registered even field not in the schema is skipped like any even one.
    assert!(wire::decode(hello(&hx("FD0728 01 74"))).unwrap().is_some());
    // BYE and HOLDER_LEAVING take no field at all, `H_REQ` included.
    for ty in [BYE, HOLDER_LEAVING] {
        assert!(matches!(
            wire::decode(Bytes::from(tlv(ty, &hx(REQ1)))),
            Err(WireError::NotInSchema { field, .. }) if field == H_REQ
        ));
    }
    // A local number of another body: PUT's body has no `resent` (0x85, retired with the
    // idempotence record), KEPT's body no `below`.
    let put = |body: &[u8]| {
        let mut content = hx(&format!("{REQ1} {SPACE} {PATH} {VAL_HI}"));
        content.extend(tlv(A_BODY, body));
        Bytes::from(tlv(PUT, &content))
    };
    assert!(wire::decode(put(&tlv(0x81, &[1]))).unwrap().is_some());
    assert_eq!(
        wire::decode(put(&tlv(0x85, b""))),
        Err(WireError::UnknownCritical(0x85))
    );
    let kept = |body: &[u8]| {
        let mut content = hx(&format!("{REQ1} {SPACE} {PATH}"));
        content.extend(tlv(A_BODY, body));
        Bytes::from(tlv(KEPT, &content))
    };
    assert!(wire::decode(kept(&tlv(0x81, b""))).unwrap().is_some());
    assert!(wire::decode(kept(&tlv(0x83, b""))).is_err());
    // A field twice, and a required one absent.
    let twice = hx(&format!("{REQ1} {REQ1}"));
    assert!(matches!(
        wire::decode(Bytes::from(tlv(UNWATCH, &twice))),
        Err(WireError::Duplicate { .. })
    ));
    assert!(matches!(
        wire::decode(Bytes::from(tlv(UNWATCH, b""))),
        Err(WireError::Missing { .. })
    ));
}

#[test]
fn h_req_zero_is_a_notice_and_a_request_with_it_is_malformed() {
    // A notice (`SPACE_STATE`) may carry H_REQ 0; any other value is malformed.
    let state = |req: &str| {
        let body = Record::SpaceState(SpaceState {
            space: n("/s"),
            state: state_a(),
        });
        let plain = body.encode().unwrap();
        let (_, content) = {
            let mut r = ndn_tlv::TlvReader::new(plain);
            r.read_tlv().unwrap()
        };
        let mut with = hx(req);
        with.extend_from_slice(&content);
        Bytes::from(tlv(SPACE_STATE, &with))
    };
    let notice = wire::decode(state("FD0721 01 00")).unwrap().unwrap();
    assert_eq!(
        notice,
        Record::SpaceState(SpaceState {
            space: n("/s"),
            state: state_a()
        })
    );
    assert!(
        wire::decode(state("FD0721 01 07")).is_err(),
        "a notice names no request"
    );
    // Every request and every answer needs a request id: 0 is refused.
    for (name, record, octets) in goldens() {
        let Some(req) = record.req() else { continue };
        assert_ne!(req, 0, "{name}");
        let needle = hx("FD0721 01 01");
        let bytes = hx(&octets);
        let at = bytes
            .windows(needle.len())
            .position(|w| w == needle.as_slice())
            .unwrap_or_else(|| panic!("{name}: no H_REQ in its vector"));
        let mut zeroed = bytes.clone();
        zeroed[at + 4] = 0;
        assert!(
            wire::decode(Bytes::from(zeroed)).is_err(),
            "{name}: H_REQ 0 on a request or an answer must be malformed"
        );
    }
    assert_eq!(Record::Bye.req(), None);
    assert_eq!(
        Record::SpaceState(SpaceState {
            space: n("/s"),
            state: state_a()
        })
        .req(),
        None
    );
}

#[test]
fn notice_six_on_the_wire_is_malformed() {
    let notice = |kind: u8| {
        let content = hx(&format!("{REQ1} FD07ED 01 {kind:02X}"));
        Bytes::from(tlv(NOTICE, &content))
    };
    assert!(wire::decode(notice(1)).unwrap().is_some());
    // 6 is "the holder changed": local only, made by the attached side, never written.
    assert!(matches!(
        wire::decode(notice(6)),
        Err(WireError::Malformed { .. })
    ));
    // The numbers nobody defines are refused too.
    assert!(wire::decode(notice(0)).is_err());
    assert!(wire::decode(notice(10)).is_err());
    // A notice that needs its detail is incomplete without it.
    assert!(wire::decode(notice(3)).is_err());
}

#[tokio::test]
async fn a_blob_record_without_a_blob_and_a_blob_without_a_record_are_protocol_errors() {
    let (holder, app) = pair();
    let put = |value: Value| {
        Record::Put(Put {
            req: 1,
            space: n("/s"),
            path: n("/k"),
            value,
            durable: None,
            merged: None,
            pieces: false,
        })
        .encode()
        .unwrap()
    };
    // The record names a blob (A_BLOB) and was sent with no blob.
    app.send(put(Value::Blob(200_000))).await.unwrap();
    let err = wire::open(holder.recv().await.unwrap()).unwrap_err();
    assert!(err.is_protocol(), "{err}");
    // A blob came with a record that names none.
    app.send_with_blob(
        put(Value::Inline(Bytes::from_static(b"hi"))),
        Bytes::from_static(b"stray"),
    )
    .await
    .unwrap();
    let err = wire::open(holder.recv().await.unwrap()).unwrap_err();
    assert!(err.is_protocol(), "{err}");
    // A blob of another size than A_BLOB says fails the receiver's check too (§3.5 step 3).
    app.send_with_blob(put(Value::Blob(10)), Bytes::from(vec![1u8; 11]))
        .await
        .unwrap();
    let err = wire::open(holder.recv().await.unwrap()).unwrap_err();
    assert!(err.is_protocol(), "{err}");
    // The honest pair opens, and the blob is the record's value in place.
    app.send_with_blob(put(Value::Blob(10)), Bytes::from(vec![1u8; 10]))
        .await
        .unwrap();
    let opened = wire::open(holder.recv().await.unwrap()).unwrap().unwrap();
    assert!(matches!(
        opened.record,
        Record::Put(Put {
            value: Value::Blob(10),
            ..
        })
    ));
    assert_eq!(opened.blob.unwrap().as_slice(), &[1u8; 10]);
    // A plain record opens without a blob; a skipped (even) record is dropped with its blob.
    app.send(put(Value::Inline(Bytes::from_static(b"hi"))))
        .await
        .unwrap();
    assert!(
        wire::open(holder.recv().await.unwrap())
            .unwrap()
            .unwrap()
            .blob
            .is_none()
    );
    app.send_with_blob(Bytes::from(tlv(0x07C8, b"")), Bytes::from_static(b"zz"))
        .await
        .unwrap();
    assert!(wire::open(holder.recv().await.unwrap()).unwrap().is_none());
    // One blob a record: a record with two is malformed.
    let two = Record::KeptIs(KeptIs {
        req: 1,
        items: vec![
            WireItem {
                value: Value::Blob(200_000),
                ..item()
            },
            WireItem {
                value: Value::Blob(200_000),
                ..item()
            },
        ],
        more: false,
    });
    assert!(matches!(two.encode(), Err(WireError::TooMany { .. })));
}

#[test]
fn the_retired_numbers_decode_as_unknown_critical() {
    // Records dropped in SHAPES-ATTACH §7.2 and §11: REMOVE, MEMBERS, MEMBERS_ARE, LET_GO.
    for ty in RETIRED_RECORDS {
        assert_eq!(ty % 2, 1);
        assert_eq!(
            wire::decode(Bytes::from(tlv(ty, &hx(REQ1)))),
            Err(WireError::UnknownCritical(ty)),
            "{ty:#06x}"
        );
    }
    assert_eq!(RETIRED_RECORDS, [0x0791, 0x07AF, 0x07B1, 0x07B3]);
    // The field A_INSTANCE (0x07D1) went with the idempotence record: HELLO refuses it.
    assert_eq!(RETIRED_FIELDS, [0x07D1]);
    let mut content = hx(&format!("{REQ1} FD07C7 02 65 64 FD07C9 01 01"));
    content.extend(tlv(0x07D1, &[0; 8]));
    assert_eq!(
        wire::decode(Bytes::from(tlv(HELLO, &content))),
        Err(WireError::UnknownCritical(0x07D1))
    );
    // None of them is in a table, so none can be written: the retired numbers are not reused.
    for ty in RETIRED_RECORDS {
        assert!(!R6_RECORDS.contains(&ty));
    }
    assert!(!R6_FIELDS.contains(&0x07D1));
}

#[test]
fn a_record_type_is_decoded_by_the_table_it_is_in_and_the_rest_is_unknown() {
    // An odd number in neither table is malformed, an even one is skipped, wherever it lies:
    // below R9's block, in the free numbers between the blocks, past R6's, in ndn-agent's block.
    for ty in [0x0601u64, 0x0779, 0x0781 - 2, 0x0801, 0x0821] {
        assert_eq!(
            wire::decode(Bytes::from(tlv(ty, b""))),
            Err(WireError::UnknownCritical(ty)),
            "{ty:#06x}"
        );
    }
    for ty in [0x0600u64, 0x077A, 0x0780, 0x0800, 0x0802] {
        assert_eq!(
            wire::decode(Bytes::from(tlv(ty, b""))),
            Ok(None),
            "{ty:#06x}"
        );
    }
    // A record of either table whose body is not well-formed TLV is malformed.
    assert!(wire::decode(Bytes::from(tlv(0x0701, &[0x05, 0x09]))).is_err());
    assert!(wire::decode(Bytes::from(tlv(HELLO, &[0x05, 0x09]))).is_err());
    // R9's 17 records, R6's 31 and R6's one late record (PUT_MANY) are all there is.
    assert_eq!(R9_RECORDS.len(), 17);
    assert_eq!(R6_RECORDS.len(), 31);
    assert_eq!(
        R6_LATE_RECORDS,
        [PUT_MANY, KEPT_ENTRY, EARLIER, FORGET, FORGOTTEN]
    );
}

#[test]
fn nesting_deeper_than_four_is_malformed() {
    use super::wire::{Card, Field, Schema, scan};
    // A schema that nests itself: what a future record would have to do to go past the bound.
    static DEEP: Schema = Schema {
        what: "a test group",
        fields: &[Field {
            ty: 0x81,
            name: "inner",
            card: Card::Opt,
        }],
    };
    let mut value = Vec::new();
    for _ in 0..NESTING_MAX + 1 {
        value = tlv(0x81, &value);
    }
    // Walk the groups the way a record's decoder does: one `scan` per level, depth counted.
    let mut bytes = Bytes::from(value);
    let mut depth = 1;
    let err = loop {
        match scan(bytes.clone(), &DEEP, depth) {
            Ok(found) => match found.one(0x81) {
                Some(inner) => {
                    bytes = inner.clone();
                    depth += 1;
                }
                None => panic!("the bound was never reached"),
            },
            Err(e) => break e,
        }
    };
    assert_eq!(err, WireError::TooDeep { max: NESTING_MAX });
    assert_eq!(depth, NESTING_MAX + 1);
    // Every legal record of this crate stays within the bound.
    for (name, _, octets) in goldens() {
        wire::decode(Bytes::from(hx(&octets))).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

#[test]
fn every_length_is_bounded_before_anything_is_allocated_or_mapped() {
    let put = |content: &[u8]| Bytes::from(tlv(PUT, content));
    let base = hx(&format!("{REQ1} {SPACE}"));
    // A_VALUE over 112 KiB: refused by the encoder and the decoder.
    let big = Record::Put(Put {
        req: 1,
        space: n("/s"),
        path: n("/k"),
        value: Value::Inline(Bytes::from(vec![0u8; INLINE_MAX + 1])),
        durable: None,
        merged: None,
        pieces: false,
    });
    assert!(matches!(big.encode(), Err(WireError::TooLarge { max, .. }) if max == INLINE_MAX));
    let mut c = base.clone();
    c.extend(hx(PATH));
    c.extend(tlv(A_VALUE, &vec![0u8; INLINE_MAX + 1]));
    assert!(
        matches!(wire::decode(put(&c)), Err(WireError::TooLarge { max, .. }) if max == INLINE_MAX)
    );
    let mut c = base.clone();
    c.extend(hx(PATH));
    c.extend(tlv(A_VALUE, &vec![0u8; INLINE_MAX]));
    assert!(wire::decode(put(&c)).unwrap().is_some());
    // A_PATH over 255 octets of name value.
    let long = |len: usize| {
        let comp = |c: usize| {
            let mut v = vec![0x08, c as u8];
            v.extend(vec![b'a'; c]);
            v
        };
        let mut value = comp(200);
        value.extend(comp(len - 204));
        value
    };
    let mut c = base.clone();
    c.extend(tlv(A_PATH, &long(255)));
    c.extend(hx(VAL_HI));
    assert!(wire::decode(put(&c)).unwrap().is_some());
    let mut c = base.clone();
    c.extend(tlv(A_PATH, &long(256)));
    c.extend(hx(VAL_HI));
    assert!(
        matches!(wire::decode(put(&c)), Err(WireError::TooLarge { max, .. }) if max == PATH_MAX)
    );
    // A_BLOB over PAYLOAD_MAX is malformed at decode, before any link maps anything; so is 0.
    for len in [(64u64 << 20) + 1, u64::MAX, 0] {
        let mut c = base.clone();
        c.extend(hx(PATH));
        c.extend(tlv(A_BLOB, &len.to_be_bytes()));
        assert!(wire::decode(put(&c)).is_err(), "A_BLOB {len}");
    }
    let mut c = base.clone();
    c.extend(hx(PATH));
    c.extend(tlv(A_BLOB, &(64u64 << 20).to_be_bytes()));
    assert!(wire::decode(put(&c)).unwrap().is_some());
    // A list over its bound is refused, and a name over the name bound.
    let mut c = hx(REQ1);
    for _ in 0..=LIST_MAX {
        c.extend(tlv(H_SPACE, b""));
    }
    assert!(matches!(
        wire::decode(Bytes::from(tlv(SPACES_ARE, &c))),
        Err(WireError::TooMany { max, .. }) if max == LIST_MAX
    ));
    let mut c = hx(REQ1);
    c.extend(tlv(H_SPACE, &vec![0x08; NAME_MAX + 2]));
    assert!(wire::decode(Bytes::from(tlv(OPEN, &c))).is_err());
    // Text bounds: the app's name is 1 to 64 octets, an invitation code at most 1,024.
    let hello = |app: &str| {
        Record::Hello(Hello {
            req: 1,
            app: app.into(),
            version: 1,
            agent: false,
        })
        .encode()
    };
    assert!(hello(&"a".repeat(64)).is_ok());
    assert!(hello(&"a".repeat(65)).is_err());
    assert!(hello("").is_err());
    let code = |len: usize| {
        Record::Join(Join {
            req: 1,
            code: "c".repeat(len),
        })
        .encode()
    };
    assert!(code(1024).is_ok());
    assert!(code(1025).is_err());
    // Not UTF-8 is malformed.
    let mut c = hx(REQ1);
    c.extend(tlv(A_INVITE_CODE, &[0xFF, 0xFE]));
    assert!(wire::decode(Bytes::from(tlv(JOIN, &c))).is_err());
}

#[test]
fn the_registry_has_no_collision_and_the_right_parity() {
    let mut all: Vec<(u64, &str)> = Vec::new();
    all.extend(R6_RECORDS.iter().map(|ty| (*ty, "an R6 record")));
    all.extend(R6_FIELDS.iter().map(|ty| (*ty, "an R6 field")));
    all.extend(SHARED_FIELDS.iter().map(|ty| (*ty, "a shared field")));
    all.extend(R9_RECORDS.iter().map(|ty| (*ty, "an R9 record")));
    all.extend(R6_LATE_RECORDS.iter().map(|ty| (*ty, "a late R6 record")));
    all.extend(R9_FIELDS.iter().map(|ty| (*ty, "an R9 field")));
    all.sort_unstable();
    for pair in all.windows(2) {
        assert_ne!(
            pair[0].0, pair[1].0,
            "{:#06x} is {} and {}",
            pair[0].0, pair[0].1, pair[1].1
        );
    }
    for ty in R6_RECORDS {
        assert_eq!(ty % 2, 1, "records are odd, critical: {ty:#06x}");
        assert!((0x0781..=0x07C5).contains(&ty), "{ty:#06x}");
    }
    for ty in R6_FIELDS {
        assert_eq!(ty % 2, 1, "an R6 field is critical: {ty:#06x}");
        assert!((0x07C7..=0x07FF).contains(&ty), "{ty:#06x}");
    }
    assert_eq!(R6_FIELDS.len(), 22);
    // The shared fields are R9's, with R9's numbers.
    assert_eq!(
        [
            H_REQ, H_ID, H_SPACE, H_SENDER, H_PREFIX, H_MODE, H_REASON, H_TEXT, H_RETRY, H_TRUST
        ],
        [
            0x0721, 0x0723, 0x0727, 0x0729, 0x072B, 0x072D, 0x0749, 0x0728, 0x072A, 0x072E
        ]
    );
    for ty in SHARED_FIELDS {
        assert!(
            (0x0721..=0x0753).contains(&ty),
            "{ty:#06x}: R9's field block"
        );
    }
    // Informational fields are even (skippable), every other one odd (critical).
    for ty in [H_TEXT, H_RETRY, H_TRUST] {
        assert_eq!(ty % 2, 0);
    }
    for ty in [H_REQ, H_ID, H_SPACE, H_SENDER, H_PREFIX, H_MODE, H_REASON] {
        assert_eq!(ty % 2, 1);
    }
    // R9's records: 0x0701 to 0x071F and READ_CLOSE at 0x0755, all in the delegated block.
    let r9: Vec<u64> = R9_RECORDS.to_vec();
    assert_eq!(
        r9[..16],
        (0..16).map(|i| 0x0701 + 2 * i).collect::<Vec<u64>>()[..]
    );
    assert_eq!(r9[16], 0x0755);
    // R6's late records: in R9's block, between R9's last field and the block's free end.
    assert_eq!(
        [PUT_MANY, KEPT_ENTRY, EARLIER, FORGET, FORGOTTEN],
        [0x075B, 0x075D, 0x075F, 0x0761, 0x0763]
    );
    for ty in &r9 {
        assert_eq!(ty % 2, 1, "records are odd, critical: {ty:#06x}");
    }
    for ty in R9_FIELDS {
        assert!(
            (0x0721..=0x0759).contains(&ty),
            "{ty:#06x}: R9's field block"
        );
    }
    // No number of the attach block lies in R9's own, apart from the shared fields.
    for ty in R6_RECORDS.iter().chain(R6_FIELDS.iter()) {
        assert!(*ty > 0x077F, "{ty:#06x} is inside R9's numbers");
    }
    // ndn-agent's block 0x0800-0x083F is nobody else's.
    for (ty, what) in &all {
        assert!(*ty < 0x0800, "{ty:#06x} ({what}) is in ndn-agent's block");
    }
}

/// The README's registry rows, as (first, last, row).
fn readme_rows() -> Vec<(u64, u64, &'static str)> {
    const README: &str = include_str!("../../../../../docs/specs/README.md");
    let hex_of = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok();
    let mut rows = Vec::new();
    for line in README.lines() {
        let Some(rest) = line.strip_prefix("| 0x") else {
            continue;
        };
        let cell = format!("0x{}", rest.split('|').next().unwrap_or(""));
        let numbers: Vec<u64> = cell
            .split(|c: char| !(c.is_ascii_hexdigit() || c == 'x'))
            .filter(|t| t.starts_with("0x") && t.len() > 2)
            .filter_map(hex_of)
            .collect();
        match numbers.as_slice() {
            [one] => rows.push((*one, *one, line)),
            [first, .., last] => rows.push((*first, *last, line)),
            [] => {}
        }
    }
    rows
}

#[test]
fn no_number_of_the_attach_block_collides_with_another_or_with_a_readme_block() {
    let rows = readme_rows();
    assert!(rows.len() > 10, "the README's registry table was not read");
    let numbers: Vec<u64> = R6_RECORDS
        .iter()
        .chain(R6_FIELDS.iter())
        .chain(SHARED_FIELDS.iter())
        .copied()
        .chain(R9_RECORDS)
        .chain(R6_LATE_RECORDS)
        .chain(R9_FIELDS)
        .chain(RETIRED_RECORDS)
        .chain(RETIRED_FIELDS)
        .collect();
    for ty in numbers {
        for (first, last, row) in &rows {
            if (*first..=*last).contains(&ty) {
                // 0x0700-0x07FF is heap.md's block (approved in SHAPES-RING §13 item 5): a README
                // row there must be heap.md's. No other row may hold a number of this block.
                assert!(
                    row.contains("heap.md") && *first >= 0x0700 && *last <= 0x07FF,
                    "{ty:#06x} is in a README block that is not heap.md's 0x0700-0x07FF: {row}"
                );
            }
        }
    }
    // The registry has no row that straddles the attach block and something else, and the
    // block 0x0700-0x07FF is inside what the README's sentence on where blocks start allows.
    for (first, last, row) in rows {
        if first <= 0x07FF && last >= 0x0700 {
            assert!(
                row.contains("heap.md") && first >= 0x0700 && last <= 0x07FF,
                "a README row overlaps 0x0700-0x07FF and is not heap.md's: {row}"
            );
        }
    }
}

#[test]
fn a_value_over_the_limits_of_its_field_is_refused_by_the_encoder() {
    let refused = |r: Record| r.encode().unwrap_err();
    assert!(matches!(
        refused(Record::Question(Question {
            req: 1,
            ticket: 1,
            path: n("/k"),
            query: Bytes::from(vec![0u8; QUERY_BYTES_MAX + 1]),
            by: n("/p"),
            writer: n("/p/d"),
            id: QueryId(1),
            via: Via::Signed,
            deadline_ms: 1,
        })),
        WireError::TooLarge { max, .. } if max == QUERY_BYTES_MAX
    ));
    assert!(matches!(
        refused(Record::Reply(Reply {
            req: 1,
            ticket: 1,
            answer: AppReply::Answer(Bytes::from(vec![0u8; ANSWER_MAX + 1])),
        })),
        WireError::TooLarge { max, .. } if max == ANSWER_MAX
    ));
    assert!(matches!(
        refused(Record::Verify(Verify {
            req: 1,
            space: n("/s"),
            proof: Bytes::from(vec![0u8; PROOF_MAX + 1]),
        })),
        WireError::TooLarge { max, .. } if max == PROOF_MAX
    ));
    assert!(matches!(
        refused(Record::Create(Create { req: 1, sharing: 4 })),
        WireError::Malformed { .. }
    ));
    assert!(matches!(
        refused(Record::Put(Put {
            req: 0,
            space: n("/s"),
            path: n("/k"),
            value: Value::Inline(Bytes::new()),
            durable: None,
            merged: None,
            pieces: false,
        })),
        WireError::Malformed { .. }
    ));
}

#[test]
fn the_decoder_never_panics_and_never_allocates_over_its_bounds_on_hostile_octets() {
    use proptest::prelude::*;
    use proptest::test_runner::{Config, TestRunner};
    let table: Vec<Vec<u8>> = goldens()
        .iter()
        .chain(r9_goldens().iter())
        .map(|(_, _, octets)| hx(octets))
        .collect();
    let strategy = (
        proptest::collection::vec(any::<u8>(), 0..4096),
        0..table.len(),
        proptest::collection::vec((any::<usize>(), any::<u8>(), 0..4u8), 0..6),
        any::<bool>(),
    );
    let accepted = std::cell::Cell::new(0usize);
    let mut runner = TestRunner::new(Config {
        cases: 4096,
        failure_persistence: None,
        ..Config::default()
    });
    runner
        .run(&strategy, |(noise, pick, edits, from_noise)| {
            // Either raw noise, or a golden vector with a few edits (flip, insert, delete, cut).
            let mut octets = if from_noise {
                noise
            } else {
                table[pick].clone()
            };
            for (at, byte, kind) in edits {
                if octets.is_empty() {
                    break;
                }
                let at = at % octets.len();
                match kind {
                    0 => octets[at] ^= byte | 1,
                    1 => octets.insert(at, byte),
                    2 => {
                        octets.remove(at);
                    }
                    _ => octets.truncate(at),
                }
            }
            let bytes = Bytes::from(octets);
            let (decoded, large) = count_large_allocations(1 << 20, || wire::decode(bytes.clone()));
            prop_assert_eq!(
                large,
                0,
                "an allocation of 1 MiB or more for {} octets",
                bytes.len()
            );
            if let Ok(Some(record)) = decoded {
                accepted.set(accepted.get() + 1);
                // What the decoder accepts, the encoder writes and the decoder reads back the same.
                let again = record.encode();
                prop_assert!(
                    again.is_ok(),
                    "decoded but cannot be encoded: {:?} {:?}",
                    record,
                    again
                );
                let again = wire::decode(again.unwrap());
                prop_assert_eq!(again, Ok(Some(record)));
            }
            Ok(())
        })
        .unwrap();
    assert!(
        accepted.get() > 200,
        "only {} of 4096 cases were records: the strategy no longer reaches the encoder",
        accepted.get()
    );
}

#[test]
fn hostile_lengths_cost_nothing_to_refuse() {
    // Declared lengths that exceed the octets present, in every position.
    let mut huge = vec![0xFD, 0x07, 0x8F, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF];
    huge.extend(hx(REQ1));
    let (decoded, large) = count_large_allocations(1 << 16, || wire::decode(Bytes::from(huge)));
    assert!(decoded.is_err());
    assert_eq!(large, 0);
    // A group that claims more than the record holds.
    let mut c = hx(&format!("{REQ1} {SPACE} {PATH}"));
    c.extend([
        0xFD, 0x07, 0xD5, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    ]);
    let (decoded, large) =
        count_large_allocations(1 << 16, || wire::decode(Bytes::from(tlv(KEPT, &c))));
    assert!(decoded.is_err());
    assert_eq!(large, 0);
}

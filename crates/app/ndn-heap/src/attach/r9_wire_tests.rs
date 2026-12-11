//! R9's records and fields (`SHAPES-RING.md` §7, `SHAPES-ATTACH.md` §7, §11): every record's
//! octets pinned by hand-derived vectors, every field's value encoding refused where it is out of
//! its bounds, and the rules the codec shares with R6 (H_REQ, schemas, bounds, the registry).

use bytes::Bytes;
use ndn_transport::FaceId;

use super::error_map::{CkptReason, EndReason};
use super::link::RECORD_MAX;
use super::wire::{self, *};
use super::wire_tests::{hex, hx, n, tlv};
use crate::Timestamp;
use crate::chan::aead::Aead;
use crate::chan::evidence::{ChannelEvidence, EvidenceKind};
use crate::chan::verbs::{Modes, Trust};
use crate::chan::wire::{Bind, ChannelMode, RingOwner, Window};

const REQ1: &str = "FD0721 01 01";
const REQ3: &str = "FD0721 01 03";
const REQ4: &str = "FD0721 01 04";
const ID: &str = "FD0723 08 11 22 33 44 55 66 77 88";
const ID_N: u64 = 0x1122_3344_5566_7788;
const SPACE: &str = "FD0727 03 08 01 73";

/// `byte` written `count` times, as hex.
fn rep(byte: u8, count: usize) -> String {
    format!("{byte:02X}").repeat(count)
}

fn secret(byte: u8) -> Secret {
    Secret([byte; 32])
}

fn limits() -> ChanLimits {
    ChanLimits {
        frame_max: 9000,
        outstanding: 4,
        sign_ms: 250,
        list_max: 4096,
        span_max: 1 << 24,
        silent_ms: 1000,
    }
}

fn table() -> Vec<Bind> {
    vec![Bind {
        id: 1,
        name: n("/a"),
    }]
}

fn window() -> Window {
    Window {
        messages: 256,
        bytes: 1 << 20,
        ms: 10_000,
    }
}

fn evidence() -> ChannelEvidence {
    ChannelEvidence {
        kind: EvidenceKind::Mismatch,
        channel: ID_N,
        sender: n("/d"),
        key_epoch: 1,
        seq0: 2,
        frame: Bytes::from_static(&[1, 2, 3]),
        frame_digest: None,
        ingress: FaceId(5),
        proof: Bytes::from_static(&[4, 5]),
        proof_digest: None,
        when: Timestamp(6),
    }
}

/// The table of `H_TABLE` and `H_WINDOW` as `S_TABLE` and `S_WINDOW` write them (channel.md §7).
const TABLE_HEX: &str = "FD0747 10 FD0689 0C FD06A3 01 01 FD06A5 03 08 01 61";
const WINDOW_HEX: &str = "FD0722 14 FD06A7 02 01 00 FD06A9 04 00 10 00 00 FD06AB 02 27 10";

fn ring() -> RingAddress {
    RingAddress {
        name: n("/r"),
        secret: secret(0x11),
        owner: RingOwner::Relay,
        tag: [1, 2, 3, 4, 5, 6, 7, 8],
    }
}

fn read_opened(slot: u16, slots: Vec<u16>, mode: ChannelMode) -> ReadOpened {
    ReadOpened {
        req: 4,
        id: ID_N,
        slot,
        slots,
        sender: n("/d"),
        person: n("/p"),
        mode,
        key: secret(0x55),
        key_epoch: 3,
        aead: Aead::ChaCha20Poly1305,
        ckpt_ms: 250,
        sender_key: [0x66; 32],
        ring: ring(),
        seq: 9,
        table: vec![],
        window: None,
        frame_max: 1200,
        lifetime: 3600,
    }
}

/// One golden vector for every R9 record, and variants that exercise an option.
pub(super) fn r9_goldens() -> Vec<(&'static str, Record, String)> {
    let hashes: Vec<u8> = [vec![0xA1; 24], vec![0xA2; 24]].concat();
    let sign = |list: Option<Bytes>| CkptSign {
        req: 3,
        id: ID_N,
        key_epoch: 1,
        message: [0x5A; 92],
        octets: 524_288,
        list,
    };
    vec![
        (
            "chan open",
            Record::ChanOpen(ChanOpen {
                req: 1,
                space: n("/s"),
                mode: ChannelMode::Reliable,
                ring_name: n("/r"),
                ring_secret: secret(0x11),
                relay_secret: secret(0x22),
                frame_max: 1200,
            }),
            format!(
                "FD0701 66 {REQ1} {SPACE} FD072D 01 02 FD072F 03 08 01 72 \
                 FD0731 20 {} FD0733 20 {} FD0735 02 04 B0",
                rep(0x11, 32),
                rep(0x22, 32)
            ),
        ),
        (
            "chan opened",
            Record::ChanOpened(ChanOpened {
                req: 1,
                id: ID_N,
                slot: 2,
                key: secret(0x33),
                key_epoch: 0,
                aead: Aead::Aes256Gcm,
                ckpt_ms: 250,
                limits: limits(),
                witness: true,
            }),
            format!(
                "FD0703 69 {REQ1} {ID} FD0725 01 02 FD0737 20 {} FD0739 01 00 FD073B 01 01 \
                 FD073D 01 FA FD0751 18 81 02 23 28 83 01 04 85 01 FA 87 02 10 00 \
                 89 04 01 00 00 00 8B 02 03 E8 FD0726 00",
                rep(0x33, 32)
            ),
        ),
        (
            "chan state ask",
            Record::ChanStateAsk(ChanStateAsk { req: 1, id: ID_N }),
            format!("FD0705 11 {REQ1} {ID}"),
        ),
        (
            "chan state",
            Record::ChanState(ChanState {
                req: 1,
                id: ID_N,
                seq: 5,
                table: table(),
                window: Some(window()),
            }),
            format!("FD0707 42 {REQ1} {ID} FD0745 01 05 {TABLE_HEX} {WINDOW_HEX}"),
        ),
        (
            "chan state, no table and no window",
            Record::ChanState(ChanState {
                req: 1,
                id: ID_N,
                seq: 5,
                table: vec![],
                window: None,
            }),
            format!("FD0707 16 {REQ1} {ID} FD0745 01 05"),
        ),
        (
            "ckpt sign, with the witness list",
            Record::CkptSign(sign(Some(Bytes::from(hashes)))),
            format!(
                "FD0709 B2 {REQ3} {ID} FD0739 01 01 FD073F 5C {} FD0743 04 00 08 00 00 \
                 FD0724 30 {} {}",
                rep(0x5A, 92),
                rep(0xA1, 24),
                rep(0xA2, 24)
            ),
        ),
        (
            "ckpt sign, no list",
            Record::CkptSign(sign(None)),
            format!(
                "FD0709 7E {REQ3} {ID} FD0739 01 01 FD073F 5C {} FD0743 04 00 08 00 00",
                rep(0x5A, 92)
            ),
        ),
        (
            "ckpt signed",
            Record::CkptSigned(CkptSigned {
                req: 3,
                id: ID_N,
                signature: [0x7E; 64],
            }),
            format!("FD070B 55 {REQ3} {ID} FD0741 40 {}", rep(0x7E, 64)),
        ),
        (
            "ckpt refused",
            Record::CkptRefused(CkptRefused {
                req: 3,
                id: ID_N,
                reason: CkptReason::Rate,
                text: Some("slow".into()),
                retry_ms: Some(500),
            }),
            format!("FD070D 24 {REQ3} {ID} FD0749 01 8D FD0728 04 73 6C 6F 77 FD072A 02 01 F4"),
        ),
        (
            "receiver added, since",
            Record::ReceiverAdded(ReceiverAdded {
                id: ID_N,
                welcome: ReceiverWelcome::Since(7),
            }),
            format!("FD070F 16 {ID} FD0753 01 03 FD072C 01 07"),
        ),
        (
            "receiver added, fresh",
            Record::ReceiverAdded(ReceiverAdded {
                id: ID_N,
                welcome: ReceiverWelcome::Fresh,
            }),
            format!("FD070F 11 {ID} FD0753 01 01"),
        ),
        (
            "rekey",
            Record::Rekey(Rekey {
                id: ID_N,
                key: secret(0x44),
                key_epoch: 2,
            }),
            format!("FD0711 35 {ID} FD0737 20 {} FD0739 01 02", rep(0x44, 32)),
        ),
        (
            "chan close",
            Record::ChanClose(ChanClose { id: ID_N }),
            format!("FD0713 0C {ID}"),
        ),
        (
            "chan end",
            Record::ChanEnd(ChanEnd {
                id: ID_N,
                reason: EndReason::TrustMoved,
                text: Some("moved".into()),
            }),
            format!("FD0715 1A {ID} FD0749 01 A0 FD0728 05 6D 6F 76 65 64"),
        ),
        (
            "chan end, the witness caught the app",
            Record::ChanEnd(ChanEnd {
                id: ID_N,
                reason: EndReason::WitnessLied,
                text: None,
            }),
            format!("FD0715 11 {ID} FD0749 01 A5"),
        ),
        (
            "read open, one named sender",
            Record::ReadOpen(ReadOpen {
                req: 4,
                space: n("/s"),
                sender: Some(n("/d")),
                modes: Modes {
                    latest: true,
                    reliable: false,
                    window: true,
                },
                prefix: n("/k"),
                trust: Trust::Verified,
                slot: Some(2),
            }),
            format!(
                "FD0717 2E {REQ4} {SPACE} FD0729 03 08 01 64 FD072D 01 01 FD072D 01 03 \
                 FD072B 03 08 01 6B FD072E 01 02 FD0725 01 02"
            ),
        ),
        (
            "read open, the space (no H_SENDER)",
            Record::ReadOpen(ReadOpen {
                req: 4,
                space: n("/s"),
                sender: None,
                modes: Modes::ALL,
                prefix: n("/"),
                trust: Trust::Prompt,
                slot: None,
            }),
            format!("FD0717 1B {REQ4} {SPACE} FD072D 01 01 FD072D 01 02 FD072D 01 03"),
        ),
        (
            "read opened, with the siblings",
            Record::ReadOpened(read_opened(1, vec![1, 2], ChannelMode::Reliable)),
            format!(
                "FD0719 D5 {REQ4} {ID} FD0725 01 01 FD0730 04 00 01 00 02 FD0729 03 08 01 64 \
                 FD0759 03 08 01 70 \
                 FD072D 01 02 FD0737 20 {} FD0739 01 03 FD073B 01 02 FD073D 01 FA \
                 FD074B 20 {} FD074D 38 FD072F 03 08 01 72 FD0731 20 {} 81 01 02 \
                 83 08 01 02 03 04 05 06 07 08 FD0745 01 09 FD0735 02 04 B0 FD074F 02 0E 10",
                rep(0x55, 32),
                rep(0x66, 32),
                rep(0x11, 32)
            ),
        ),
        (
            "read opened, alone, with a table and a window",
            Record::ReadOpened(ReadOpened {
                table: table(),
                window: Some(window()),
                ring: RingAddress {
                    owner: RingOwner::Origin,
                    tag: [0; 8],
                    ..ring()
                },
                ..read_opened(0, vec![0], ChannelMode::Latest)
            }),
            format!(
                "FD0719 F9 {REQ4} {ID} FD0725 01 00 FD0729 03 08 01 64 FD0759 03 08 01 70 \
                 FD072D 01 01 FD0737 20 {} FD0739 01 03 FD073B 01 02 FD073D 01 FA \
                 FD074B 20 {} FD074D 38 FD072F 03 08 01 72 FD0731 20 {} 81 01 01 \
                 83 08 00 00 00 00 00 00 00 00 FD0745 01 09 {TABLE_HEX} {WINDOW_HEX} \
                 FD0735 02 04 B0 FD074F 02 0E 10",
                rep(0x55, 32),
                rep(0x66, 32),
                rep(0x11, 32)
            ),
        ),
        (
            "read rekey",
            Record::ReadRekey(ReadRekey {
                id: ID_N,
                key: secret(0x77),
                key_epoch: 4,
            }),
            format!("FD071B 35 {ID} FD0737 20 {} FD0739 01 04", rep(0x77, 32)),
        ),
        (
            "read end, one slot",
            Record::ReadEnd(ReadEnd {
                req: 4,
                id: Some(ID_N),
                slot: Some(1),
                reason: EndReason::SenderGone,
                text: None,
            }),
            format!("FD071D 1B {REQ4} {ID} FD0725 01 01 FD0749 01 A2"),
        ),
        (
            "read end, the whole read",
            Record::ReadEnd(ReadEnd {
                req: 4,
                id: None,
                slot: None,
                reason: EndReason::GrantWithdrawn,
                text: Some("withdrawn".into()),
            }),
            format!("FD071D 17 {REQ4} FD0749 01 90 FD0728 09 77 69 74 68 64 72 61 77 6E"),
        ),
        (
            "evidence",
            Record::Evidence(Evidence {
                id: ID_N,
                evidence: evidence(),
            }),
            format!(
                "FD071F 45 {ID} FD0757 35 02 01 11 22 33 44 55 66 77 88 00 00 00 01 \
                 00 00 00 00 00 00 00 02 00 00 00 00 00 00 00 05 00 00 00 00 00 00 00 06 \
                 05 07 03 08 01 64 03 01 01 02 03 02 01 04 05"
            ),
        ),
        (
            "read close",
            Record::ReadClose(ReadClose { req: 4 }),
            format!("FD0755 05 {REQ4}"),
        ),
    ]
}

fn golden(name: &str) -> (Record, String) {
    r9_goldens()
        .into_iter()
        .find(|(n, _, _)| *n == name)
        .map(|(_, r, o)| (r, o))
        .unwrap_or_else(|| panic!("no golden named {name}"))
}

fn octets_of(name: &str) -> String {
    golden(name).1
}

// -- Rebuilding a golden with one field changed ------------------------------------------------------

fn parts(octets: &[u8]) -> (u64, Vec<(u64, Vec<u8>)>) {
    let mut r = ndn_tlv::TlvReader::new(Bytes::copy_from_slice(octets));
    let (ty, body) = r.read_tlv().expect("a golden is one TLV");
    let mut inner = ndn_tlv::TlvReader::new(body);
    let mut out = Vec::new();
    while !inner.is_empty() {
        let (t, v) = inner.read_tlv().expect("a golden's fields are TLVs");
        out.push((t, v.to_vec()));
    }
    (ty, out)
}

fn build(ty: u64, fields: &[(u64, Vec<u8>)]) -> Bytes {
    let mut body = Vec::new();
    for (t, v) in fields {
        body.extend(tlv(*t, v));
    }
    Bytes::from(tlv(ty, &body))
}

/// `octets` with its first field `field` set to `value`.
fn with(octets: &str, field: u64, value: &[u8]) -> Bytes {
    let (ty, mut f) = parts(&hx(octets));
    f.iter_mut()
        .find(|(t, _)| *t == field)
        .unwrap_or_else(|| panic!("no field {field:#06x} in the vector"))
        .1 = value.to_vec();
    build(ty, &f)
}

/// `octets` without its field `field`.
fn without(octets: &str, field: u64) -> Bytes {
    let (ty, mut f) = parts(&hx(octets));
    let before = f.len();
    f.retain(|(t, _)| *t != field);
    assert!(f.len() < before, "no field {field:#06x} in the vector");
    build(ty, &f)
}

/// `octets` with one more field.
fn plus(octets: &str, field: u64, value: &[u8]) -> Bytes {
    let (ty, mut f) = parts(&hx(octets));
    f.push((field, value.to_vec()));
    build(ty, &f)
}

fn decoded(b: Bytes) -> Result<Record, WireError> {
    wire::decode(b).map(|r| r.expect("not skipped"))
}

// -- The vectors -------------------------------------------------------------------------------------

#[test]
fn every_r9_record_round_trips_with_golden_octets() {
    let table = r9_goldens();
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
        assert_eq!(back.record_type(), parts(&want).0, "{name}");
    }
    // The registry is pinned: every record of R9 has a vector, and nothing else is in the table.
    for ty in R9_RECORDS {
        assert!(
            table.iter().any(|(_, r, _)| r.record_type() == ty),
            "no golden vector for the record {ty:#06x}"
        );
    }
    assert_eq!(R9_RECORDS.len(), 17);
}

#[test]
fn the_numbers_are_the_documents() {
    assert_eq!(
        R9_RECORDS,
        [
            CHAN_OPEN,
            CHAN_OPENED,
            CHAN_STATE_ASK,
            CHAN_STATE,
            CKPT_SIGN,
            CKPT_SIGNED,
            CKPT_REFUSED,
            RECEIVER_ADDED,
            REKEY,
            CHAN_CLOSE,
            CHAN_END,
            READ_OPEN,
            READ_OPENED,
            READ_REKEY,
            READ_END,
            EVIDENCE,
            READ_CLOSE,
        ]
    );
    assert_eq!(
        R9_RECORDS[..16],
        (0..16).map(|i| 0x0701 + 2 * i).collect::<Vec<u64>>()[..]
    );
    assert_eq!(READ_CLOSE, 0x0755);
    // Odd and critical: every number the SHAPES-RING §7 table lists as such.
    let odd = [
        (H_REQ, 0x0721),
        (H_ID, 0x0723),
        (H_SLOT, 0x0725),
        (H_SPACE, 0x0727),
        (H_SENDER, 0x0729),
        (H_PREFIX, 0x072B),
        (H_MODE, 0x072D),
        (H_RING_NAME, 0x072F),
        (H_RING_SECRET, 0x0731),
        (H_RELAY_SECRET, 0x0733),
        (H_FRAME_MAX, 0x0735),
        (H_KEY, 0x0737),
        (H_KEY_EPOCH, 0x0739),
        (H_AEAD, 0x073B),
        (H_CKPT_MS, 0x073D),
        (H_MESSAGE, 0x073F),
        (H_SIGNATURE, 0x0741),
        (H_OCTETS, 0x0743),
        (H_SEQ, 0x0745),
        (H_TABLE, 0x0747),
        (H_REASON, 0x0749),
        (H_SENDER_KEY, 0x074B),
        (H_RING, 0x074D),
        (H_LIFETIME, 0x074F),
        (H_LIMITS, 0x0751),
        (H_WELCOME, 0x0753),
        (H_EVIDENCE, 0x0757),
        (H_PERSON, 0x0759),
    ];
    for (got, want) in odd {
        assert_eq!(got, want);
        assert_eq!(got % 2, 1, "{got:#06x} is critical");
    }
    // Even and skippable: optional or informational.
    let even = [
        (H_WINDOW, 0x0722),
        (H_LIST, 0x0724),
        (H_WITNESS, 0x0726),
        (H_TEXT, 0x0728),
        (H_RETRY, 0x072A),
        (H_SINCE, 0x072C),
        (H_TRUST, 0x072E),
        (H_SLOTS, 0x0730),
    ];
    for (got, want) in even {
        assert_eq!(got, want);
        assert_eq!(got % 2, 0, "{got:#06x} is skippable");
    }
    // Every field R9 owns is in the table, once; the shared ones are the shared table's.
    let mut owned: Vec<u64> = odd.iter().chain(even.iter()).map(|(n, _)| *n).collect();
    owned.sort_unstable();
    let mut listed: Vec<u64> = R9_FIELDS
        .iter()
        .chain(SHARED_FIELDS.iter())
        .copied()
        .collect();
    listed.sort_unstable();
    assert_eq!(owned, listed);
    for ty in R9_FIELDS {
        assert!((0x0721..=0x0759).contains(&ty), "{ty:#06x}");
    }
}

#[test]
fn the_free_numbers_of_r9s_block_are_unknown() {
    // 0x0759 is a field (H_PERSON), 0x075B, 0x075D, 0x075F, 0x0761 and 0x0763 are R6's PUT_MANY,
    // KEPT_ENTRY, EARLIER, FORGET and FORGOTTEN, 0x0765-0x0777 are free: odd is critical, even
    // skipped.
    for ty in [0x0757, 0x0759, 0x0765, 0x0777] {
        assert_eq!(
            wire::decode(Bytes::from(tlv(ty, &hx(REQ1)))),
            Err(WireError::UnknownCritical(ty)),
            "{ty:#06x}"
        );
    }
    for ty in [0x0702, 0x0720, 0x0756, 0x0758, 0x0776] {
        assert_eq!(
            wire::decode(Bytes::from(tlv(ty, &hx(REQ1)))),
            Ok(None),
            "{ty:#06x}"
        );
    }
    // PUT_MANY, KEPT_ENTRY, EARLIER and FORGET are records: a request with no space is
    // malformed, not unknown.
    for ty in [0x075B, 0x075D, 0x075F, 0x0761] {
        assert!(
            matches!(
                wire::decode(Bytes::from(tlv(ty, &hx(REQ1)))),
                Err(WireError::Missing { .. })
            ),
            "{ty:#06x}"
        );
    }
    // A field number as a record is no record either.
    assert_eq!(
        wire::decode(Bytes::from(tlv(H_ID, &hx(REQ1)))),
        Err(WireError::UnknownCritical(H_ID))
    );
}

// -- Size ------------------------------------------------------------------------------------------

#[test]
fn a_record_over_131072_octets_is_refused_and_the_witness_list_is_bounded_by_n() {
    let sign = |items: usize| {
        Record::CkptSign(CkptSign {
            req: 3,
            id: ID_N,
            key_epoch: 1,
            message: [0x5A; 92],
            octets: 1,
            list: Some(Bytes::from(vec![0xA1; items * 24])),
        })
    };
    // 4,096 items of 24 octets are 98,304 octets: the biggest list the checkpoint rule allows
    // fits one record with room to spare, so `n` bounds it and the record limit never does.
    assert_eq!(WITNESS_LIST_MAX, 4096);
    let at_limit = sign(WITNESS_LIST_MAX).encode().expect("a full list fits");
    assert!(at_limit.len() < RECORD_MAX - 20_000);
    assert!(wire::decode(at_limit.clone()).unwrap().is_some());
    // More than 4,096 items is TooMany whatever the record holds.
    assert!(matches!(
        sign(WITNESS_LIST_MAX + 1).encode(),
        Err(WireError::TooMany { max, .. }) if max == WITNESS_LIST_MAX
    ));
    // A decoder refuses an oversized record before it reads it.
    let mut over = at_limit.to_vec();
    over.resize(RECORD_MAX + 1, 0);
    assert!(matches!(
        wire::decode(Bytes::from(over)),
        Err(WireError::TooLarge { max, .. }) if max == RECORD_MAX
    ));
    // The evidence record: two parts of 100 KiB are more than a record, and the sender is to send
    // the hash of a part instead (the part is kept as length and digest above 128 KiB).
    let big = |len: usize| {
        Record::Evidence(Evidence {
            id: ID_N,
            evidence: ChannelEvidence {
                frame: Bytes::from(vec![9; len]),
                proof: Bytes::from(vec![8; len]),
                ..evidence()
            },
        })
    };
    assert!(big(50_000).encode().is_ok());
    assert!(matches!(
        big(100 * 1024).encode(),
        Err(WireError::TooLarge { max, .. }) if max == RECORD_MAX
    ));
}

// -- Schemas and shared rules ------------------------------------------------------------------------

#[test]
fn an_unknown_odd_field_is_malformed_and_an_unknown_even_one_is_skipped_in_every_r9_record() {
    for (name, record, octets) in r9_goldens() {
        let skipped = decoded(plus(&octets, 0x07FE, b"future"))
            .unwrap_or_else(|e| panic!("{name}: an unknown even field is skipped: {e}"));
        assert_eq!(skipped, record, "{name}");
        assert_eq!(
            decoded(plus(&octets, 0x0765, b"")),
            Err(WireError::UnknownCritical(0x0765)),
            "{name}: an odd number nobody defines"
        );
        // A field of R6, and a field of R9 that the record does not list.
        assert!(
            matches!(
                decoded(plus(&octets, A_PATH, b"")),
                Err(WireError::NotInSchema { .. })
            ),
            "{name}: A_PATH is another layer's"
        );
        assert!(
            matches!(
                decoded(plus(&octets, H_SIGNATURE, &[0; 64])),
                Err(WireError::NotInSchema { .. } | WireError::Duplicate { .. })
            ),
            "{name}: H_SIGNATURE is in no record but CKPT_SIGNED"
        );
        // A field twice.
        let (_, fields) = parts(&hx(&octets));
        let (ty, first) = &fields[0];
        assert!(
            matches!(
                decoded(plus(&octets, *ty, first)),
                Err(WireError::Duplicate { .. })
            ),
            "{name}: a field twice is ambiguous"
        );
    }
}

#[test]
fn an_unknown_field_inside_a_group_follows_the_same_rule() {
    // H_LIMITS, H_RING, H_TABLE's binds and H_WINDOW: even skipped, odd refused.
    let group = |name: &str, field: u64, extra: &[u8]| -> Result<Record, WireError> {
        let octets = octets_of(name);
        let (_, f) = parts(&hx(&octets));
        let (_, inner) = f.iter().find(|(t, _)| *t == field).unwrap().clone();
        let mut inner = inner;
        inner.extend_from_slice(extra);
        decoded(with(&octets, field, &inner))
    };
    for (name, field) in [
        ("chan opened", H_LIMITS),
        ("read opened, with the siblings", H_RING),
        ("chan state", H_WINDOW),
        ("chan state", H_TABLE),
    ] {
        let (record, _) = golden(name);
        assert_eq!(
            group(name, field, &tlv(0x88, b"future")).unwrap(),
            record,
            "{name} {field:#06x}: an even inner field is skipped"
        );
        assert_eq!(
            group(name, field, &tlv(0xFB, b"")),
            Err(WireError::UnknownCritical(0xFB)),
            "{name} {field:#06x}: an odd inner field is refused"
        );
    }
}

#[test]
fn h_req_is_the_requesters_and_never_0_on_a_request_or_an_answer() {
    for (name, record, octets) in r9_goldens() {
        let Some(req) = record.req() else { continue };
        assert_ne!(req, 0, "{name}");
        assert!(
            decoded(with(&octets, H_REQ, &[0])).is_err(),
            "{name}: H_REQ 0 on a request or an answer is malformed"
        );
        assert!(
            matches!(
                decoded(without(&octets, H_REQ)),
                Err(WireError::Missing { .. })
            ),
            "{name}: a request or an answer names its request"
        );
    }
    // The records that carry no request id: H_REQ may be 0 (a notice) and nothing else.
    for name in [
        "receiver added, since",
        "rekey",
        "chan close",
        "chan end",
        "read rekey",
        "evidence",
    ] {
        let (record, octets) = golden(name);
        assert_eq!(record.req(), None, "{name}");
        assert_eq!(
            decoded(plus(&octets, H_REQ, &[0])).unwrap(),
            record,
            "{name}: a notice may say H_REQ 0"
        );
        assert!(
            decoded(plus(&octets, H_REQ, &[7])).is_err(),
            "{name}: a notice names no request"
        );
    }
    // `READ_OPENED` and `READ_END` always carry the READ_OPEN's id (SHAPES-ATTACH §7.2).
    for name in ["read opened, with the siblings", "read end, one slot"] {
        let (record, octets) = golden(name);
        assert_eq!(record.req(), Some(4), "{name}");
        assert!(decoded(plus(&octets, H_REQ, &[4])).is_err(), "{name}");
    }
    // The encoder refuses 0 as well.
    let mut zero = golden("read close").0;
    if let Record::ReadClose(c) = &mut zero {
        c.req = 0;
    }
    assert!(matches!(zero.encode(), Err(WireError::Malformed { .. })));
}

// -- READ_OPEN, READ_CLOSE ---------------------------------------------------------------------------

#[test]
fn read_open_with_and_without_h_sender_and_its_set_of_modes() {
    let (named, named_octets) = golden("read open, one named sender");
    let (space, space_octets) = golden("read open, the space (no H_SENDER)");
    let (Record::ReadOpen(named), Record::ReadOpen(space)) = (named, space) else {
        panic!("read opens");
    };
    assert_eq!(named.sender, Some(n("/d")));
    assert_eq!(space.sender, None);
    // `H_SENDER` is the one field that tells them apart: take it away and the first is the second.
    let listener = decoded(without(&named_octets, H_SENDER)).unwrap();
    let Record::ReadOpen(listener) = listener else {
        panic!("read open")
    };
    assert_eq!(listener.sender, None);
    assert_eq!(listener.space, named.space);
    // Defaults written out are read: an empty prefix, the default trust, H_SENDER absent.
    let plain = plus(&space_octets, H_PREFIX, b"");
    assert_eq!(decoded(plain).unwrap().req(), Some(4));
    let prompt = plus(&space_octets, H_TRUST, &[1]);
    let Record::ReadOpen(read) = decoded(prompt).unwrap() else {
        panic!()
    };
    assert_eq!(read.trust, Trust::Prompt);
    // The modes are a set of 1-3 from {Latest, Reliable, Window}, written ascending, once each.
    let modes = |values: &[u8]| {
        let (ty, mut f) = parts(&hx(&space_octets));
        f.retain(|(t, _)| *t != H_MODE);
        for v in values {
            f.push((H_MODE, vec![*v]));
        }
        build(ty, &f)
    };
    assert!(decoded(modes(&[2])).is_ok());
    assert!(decoded(modes(&[1, 3])).is_ok());
    for bad in [&[][..], &[3, 1], &[2, 2], &[0], &[4], &[1, 2, 3, 3], &[5]] {
        assert!(
            decoded(modes(bad)).is_err(),
            "the modes {bad:?} are not a set of Latest, Reliable and Window"
        );
    }
    let mut none = space.clone();
    none.modes = Modes {
        latest: false,
        reliable: false,
        window: false,
    };
    assert!(Record::ReadOpen(none).encode().is_err(), "no mode at all");
    // A trust of another number, and a slot over 65,535.
    assert!(decoded(plus(&space_octets, H_TRUST, &[3])).is_err());
    assert!(decoded(plus(&space_octets, H_TRUST, &[0])).is_err());
    assert!(decoded(plus(&space_octets, H_SLOT, &[0, 1, 0, 0])).is_err());
    // `READ_CLOSE` names the READ_OPEN it ends, by H_REQ, and only that.
    let (close, close_octets) = golden("read close");
    assert_eq!(close.req(), Some(4));
    assert!(decoded(plus(&close_octets, H_ID, &[0; 8])).is_err());
}

#[test]
fn a_mode_is_one_two_or_three_and_a_channel_open_may_say_four_to_be_refused_by_name() {
    let (_, open) = golden("chan open");
    for (value, want) in [
        (1u8, ChannelMode::Latest),
        (2, ChannelMode::Reliable),
        (3, ChannelMode::Window),
        // The holder's refusal for `Ask` is `OpenRefused`, so the request must decode.
        (4, ChannelMode::Ask),
    ] {
        let Record::ChanOpen(r) = decoded(with(&open, H_MODE, &[value])).unwrap() else {
            panic!()
        };
        assert_eq!(r.mode, want);
    }
    for value in [0u8, 5, 255] {
        assert!(decoded(with(&open, H_MODE, &[value])).is_err());
    }
    assert!(decoded(with(&open, H_MODE, &[0, 0, 0, 0, 0, 0, 0, 2, 2])).is_err());
    // What the holder says is a session of a mode that carries frames.
    let (_, opened) = golden("read opened, with the siblings");
    assert!(decoded(with(&opened, H_MODE, &[4])).is_err());
    assert!(decoded(with(&opened, H_MODE, &[3])).is_ok());
}

// -- Each field's value --------------------------------------------------------------------------------

#[test]
fn the_fixed_size_fields_are_exactly_their_size() {
    let cases: &[(&str, u64, usize)] = &[
        ("chan state ask", H_ID, 8),
        ("chan open", H_RING_SECRET, 32),
        ("chan open", H_RELAY_SECRET, 32),
        ("chan opened", H_KEY, 32),
        ("rekey", H_KEY, 32),
        ("read rekey", H_KEY, 32),
        ("ckpt sign, no list", H_MESSAGE, 92),
        ("ckpt signed", H_SIGNATURE, 64),
        ("read opened, with the siblings", H_SENDER_KEY, 32),
        ("read opened, with the siblings", H_KEY, 32),
    ];
    for (name, field, size) in cases {
        let octets = octets_of(name);
        let (record, _) = golden(name);
        assert_eq!(
            decoded(with(&octets, *field, &vec![0xEE; *size]))
                .unwrap()
                .record_type(),
            record.record_type(),
            "{name} {field:#06x}"
        );
        for wrong in [0, size - 1, size + 1, size * 2] {
            assert!(
                decoded(with(&octets, *field, &vec![0xEE; wrong])).is_err(),
                "{name} {field:#06x}: {wrong} octets where {size} are the size"
            );
        }
    }
    // The encoder checks what it can: a list is a whole number of 24-octet items (seq0, hash).
    let sign = |list: Vec<u8>| {
        Record::CkptSign(CkptSign {
            req: 1,
            id: 1,
            key_epoch: 0,
            message: [0; 92],
            octets: 0,
            list: Some(Bytes::from(list)),
        })
    };
    assert!(sign(vec![0; 48]).encode().is_ok());
    assert!(sign(vec![0; 47]).encode().is_err());
    assert!(sign(vec![]).encode().is_ok(), "an empty range lists none");
    let (_, signed) = golden("ckpt sign, with the witness list");
    for wrong in [1, 23, 25, 49] {
        assert!(
            decoded(with(&signed, H_LIST, &vec![0xA1; wrong])).is_err(),
            "a list of {wrong} octets is not whole items"
        );
    }
    assert!(decoded(with(&signed, H_LIST, &[])).is_ok());
}

#[test]
fn numbers_are_bounded_by_what_they_count() {
    let (_, opened) = golden("chan opened");
    // The slot of a delegated channel is 1 to 65,535 (0 is the holder's own); the epoch 32 bits.
    assert!(decoded(with(&opened, H_SLOT, &[0])).is_err());
    assert!(decoded(with(&opened, H_SLOT, &[0xFF, 0xFF])).is_ok());
    assert!(decoded(with(&opened, H_SLOT, &[0, 1, 0, 0])).is_err());
    assert!(decoded(with(&opened, H_KEY_EPOCH, &[0xFF, 0xFF, 0xFF, 0xFF])).is_ok());
    assert!(decoded(with(&opened, H_KEY_EPOCH, &[0, 0, 0, 1, 0, 0, 0, 0])).is_err());
    // A number is 1, 2, 4 or 8 octets: three are no number, none are no number.
    assert!(decoded(with(&opened, H_CKPT_MS, &[0, 0, 5])).is_err());
    assert!(decoded(with(&opened, H_CKPT_MS, &[])).is_err());
    assert!(decoded(with(&opened, H_CKPT_MS, &[0, 0, 0, 0, 0, 0, 0, 5])).is_ok());
    // The AEAD is 1 (AES-256-GCM) or 2 (ChaCha20-Poly1305).
    for (value, ok) in [(0u8, false), (1, true), (2, true), (3, false)] {
        assert_eq!(decoded(with(&opened, H_AEAD, &[value])).is_ok(), ok);
    }
    // A session's lifetime is what a sender gives: 60 to 86,400 seconds.
    let (_, read) = golden("read opened, with the siblings");
    for (seconds, ok) in [(59u32, false), (60, true), (86_400, true), (86_401, false)] {
        assert_eq!(
            decoded(with(&read, H_LIFETIME, &seconds.to_be_bytes())).is_ok(),
            ok,
            "{seconds}"
        );
    }
    // The frame limit is 32 bits.
    let (_, open) = golden("chan open");
    assert!(decoded(with(&open, H_FRAME_MAX, &[0, 0, 0, 1, 0, 0, 0, 0])).is_err());
}

#[test]
fn the_slots_of_a_session_are_u16s_that_list_their_own() {
    let (_, read) = golden("read opened, with the siblings");
    let slots = |values: &[u16]| -> Result<Record, WireError> {
        let bytes: Vec<u8> = values.iter().flat_map(|s| s.to_be_bytes()).collect();
        decoded(with(&read, H_SLOTS, &bytes))
    };
    // This session's slot (1) is among them.
    assert!(slots(&[1, 2]).is_ok());
    assert!(slots(&[2, 1, 7]).is_ok());
    assert!(slots(&[2]).is_err(), "the session's own slot is listed");
    assert!(slots(&[1, 1]).is_err(), "none twice");
    assert!(slots(&[]).is_err(), "at least one");
    assert!(slots(&(1..=8).collect::<Vec<u16>>()).is_ok(), "eight");
    assert!(slots(&(1..=9).collect::<Vec<u16>>()).is_err(), "not nine");
    assert!(
        decoded(with(&read, H_SLOTS, &[0, 1, 0])).is_err(),
        "odd length"
    );
    // [slot] alone is the default: the writer leaves it out and a reader accepts it written.
    let Record::ReadOpened(r) = slots(&[1]).unwrap() else {
        panic!()
    };
    assert_eq!(r.slots, vec![1]);
    assert!(!hex(&Record::ReadOpened(r).encode().unwrap()).contains("FD 07 30"));
    // The encoder refuses what the decoder would.
    let mut bad = read_opened(1, vec![2], ChannelMode::Reliable);
    assert!(Record::ReadOpened(bad.clone()).encode().is_err());
    bad.slots = (1..=9).collect();
    assert!(Record::ReadOpened(bad).encode().is_err());
}

/// The fields of a group, as `parts` reads them.
type Fields = Vec<(u64, Vec<u8>)>;

#[test]
fn the_ring_is_a_name_a_secret_an_owner_and_a_tag() {
    let (_, read) = golden("read opened, with the siblings");
    let ring_with = |change: &dyn Fn(&mut Fields)| {
        let (_, f) = parts(&hx(&read));
        let (_, inner) = f.iter().find(|(t, _)| *t == H_RING).unwrap();
        let mut r = ndn_tlv::TlvReader::new(Bytes::from(inner.clone()));
        let mut fields = Vec::new();
        while !r.is_empty() {
            let (t, v) = r.read_tlv().unwrap();
            fields.push((t, v.to_vec()));
        }
        change(&mut fields);
        let mut body = Vec::new();
        for (t, v) in &fields {
            body.extend(tlv(*t, v));
        }
        decoded(with(&read, H_RING, &body))
    };
    assert!(ring_with(&|_| {}).is_ok());
    // Owner 1 (origin) or 2 (relay).
    for (owner, ok) in [(0u8, false), (1, true), (2, true), (3, false)] {
        assert_eq!(
            ring_with(&|f| f.iter_mut().find(|(t, _)| *t == 0x81).unwrap().1 = vec![owner]).is_ok(),
            ok,
            "owner {owner}"
        );
    }
    // The tag is 8 octets, the secret 32, and each of the four is there once.
    for wrong in [0usize, 7, 9] {
        assert!(
            ring_with(&|f| f.iter_mut().find(|(t, _)| *t == 0x83).unwrap().1 = vec![1; wrong])
                .is_err(),
            "a tag of {wrong} octets"
        );
    }
    assert!(
        ring_with(&|f| f.iter_mut().find(|(t, _)| *t == H_RING_SECRET).unwrap().1 = vec![1; 31])
            .is_err()
    );
    for gone in [H_RING_NAME, H_RING_SECRET, 0x81, 0x83] {
        assert!(
            matches!(
                ring_with(&|f| f.retain(|(t, _)| *t != gone)),
                Err(WireError::Missing { .. })
            ),
            "{gone:#06x}"
        );
    }
    assert!(
        matches!(
            ring_with(&|f| f.push((0x81, vec![1]))),
            Err(WireError::Duplicate { .. })
        ),
        "the owner twice"
    );
    // A ring name is a name; a space or a channel's own field is not a ring's.
    assert!(ring_with(&|f| f.push((H_SPACE, vec![]))).is_err());
}

#[test]
fn the_two_secrets_of_a_chan_open_differ() {
    // The relay slot's secret opens the ring as the forwarder; the audience's must not.
    let (_, open) = golden("chan open");
    assert!(decoded(with(&open, H_RELAY_SECRET, &[0x11; 32])).is_err());
    let Record::ChanOpen(mut r) = golden("chan open").0 else {
        panic!()
    };
    r.relay_secret = secret(0x11);
    assert!(Record::ChanOpen(r).encode().is_err());
}

#[test]
fn the_limits_group_is_six_bounded_numbers() {
    let (_, opened) = golden("chan opened");
    let limits_with = |changes: &[(u8, Option<Vec<u8>>)]| {
        let mut fields: Vec<(u8, Vec<u8>)> = vec![
            (0x81, vec![0x23, 0x28]),
            (0x83, vec![4]),
            (0x85, vec![250]),
            (0x87, vec![0x10, 0x00]),
            (0x89, vec![1, 0, 0, 0]),
            (0x8B, vec![0x03, 0xE8]),
        ];
        for (ty, value) in changes {
            fields.retain(|(t, _)| t != ty);
            if let Some(v) = value {
                fields.push((*ty, v.clone()));
            }
        }
        let body: Vec<u8> = fields
            .iter()
            .flat_map(|(t, v)| tlv(u64::from(*t), v))
            .collect();
        decoded(with(&opened, H_LIMITS, &body))
    };
    assert!(limits_with(&[]).is_ok());
    // None is zero, the list is at most 4,096 hashes, the span at most 2^24.
    for (field, value, ok) in [
        (0x81u8, vec![0u8], false),
        (0x83, vec![0], false),
        (0x83, vec![64], true),
        (0x85, vec![0], false),
        (0x87, vec![0], false),
        (0x87, vec![0x10, 0x01], false),
        (0x89, vec![0], false),
        (0x89, vec![1, 0, 0, 1], false),
        (0x8B, vec![0], false),
    ] {
        assert_eq!(
            limits_with(&[(field, Some(value.clone()))]).is_ok(),
            ok,
            "{field:#04x} = {value:?}"
        );
    }
    for gone in [0x81u8, 0x83, 0x85, 0x87, 0x89, 0x8B] {
        assert!(
            matches!(limits_with(&[(gone, None)]), Err(WireError::Missing { .. })),
            "{gone:#04x} is always written: no hidden defaults"
        );
    }
    let mut bad = limits();
    bad.list_max = 4097;
    let mut record = ChanOpened {
        limits: bad,
        ..match golden("chan opened").0 {
            Record::ChanOpened(r) => r,
            _ => panic!(),
        }
    };
    assert!(Record::ChanOpened(record.clone()).encode().is_err());
    record.limits = ChanLimits {
        outstanding: 0,
        ..limits()
    };
    assert!(Record::ChanOpened(record).encode().is_err());
}

#[test]
fn the_table_is_s_table_and_the_window_is_s_window() {
    let (_, state) = golden("chan state");
    let table_with = |binds: &[(u64, &str)]| {
        let mut body = Vec::new();
        for (id, name) in binds {
            let mut bind = tlv(0x06A3, &[*id as u8]);
            bind.extend(tlv(0x06A5, &tlv(8, name.as_bytes())));
            body.extend(tlv(0x0689, &bind));
        }
        decoded(with(&state, H_TABLE, &body))
    };
    let Record::ChanState(r) = table_with(&[(1, "a"), (2, "b")]).unwrap() else {
        panic!()
    };
    assert_eq!(
        r.table,
        vec![
            Bind {
                id: 1,
                name: n("/a")
            },
            Bind {
                id: 2,
                name: n("/b")
            }
        ]
    );
    // 64 binds, not 65; no id twice; nothing but binds; 4 KiB.
    let many = |count: usize| -> Vec<(u64, String)> {
        (0..count)
            .map(|i| (i as u64 % 250, format!("n{i}")))
            .collect()
    };
    let table_of = |v: Vec<(u64, String)>| {
        let refs: Vec<(u64, &str)> = v.iter().map(|(i, s)| (*i, s.as_str())).collect();
        table_with(&refs)
    };
    assert!(table_of(many(64)).is_ok());
    assert!(matches!(
        table_of(many(65)),
        Err(WireError::TooMany { max: 64, .. })
    ));
    assert!(table_with(&[(1, "a"), (1, "b")]).is_err(), "an id twice");
    assert!(decoded(with(&state, H_TABLE, &tlv(0x06A3, &[1]))).is_err());
    let long = "x".repeat(200);
    let refs: Vec<(u64, &str)> = (0..40).map(|i| (i, long.as_str())).collect();
    assert!(
        table_with(&refs).is_err(),
        "40 names of 200 octets are over 4 KiB"
    );
    // A bind needs both its fields, once.
    assert!(decoded(with(&state, H_TABLE, &tlv(0x0689, &tlv(0x06A3, &[1])))).is_err());
    // The encoder has the same limits.
    let mut record = match golden("chan state").0 {
        Record::ChanState(r) => r,
        _ => panic!(),
    };
    record.table = (0..65)
        .map(|i| Bind {
            id: i,
            name: n("/a"),
        })
        .collect();
    assert!(Record::ChanState(record.clone()).encode().is_err());
    record.table = vec![
        Bind {
            id: 1,
            name: n("/a"),
        },
        Bind {
            id: 1,
            name: n("/b"),
        },
    ];
    assert!(Record::ChanState(record).encode().is_err());

    // The window: three numbers, each 1 to what a channel keeps (4,096 messages, 16 MiB, 5 min).
    let window_with = |m: u64, b: u64, ms: u64| {
        let mut body = tlv(0x06A7, &m.to_be_bytes());
        body.extend(tlv(0x06A9, &b.to_be_bytes()));
        body.extend(tlv(0x06AB, &ms.to_be_bytes()));
        decoded(with(&state, H_WINDOW, &body))
    };
    assert!(window_with(1, 1, 1).is_ok());
    assert!(window_with(4096, 16 << 20, 300_000).is_ok());
    for (m, b, ms) in [
        (0, 1, 1),
        (1, 0, 1),
        (1, 1, 0),
        (4097, 1, 1),
        (1, (16 << 20) + 1, 1),
        (1, 1, 300_001),
    ] {
        assert!(window_with(m, b, ms).is_err(), "{m} {b} {ms}");
    }
    assert!(decoded(with(&state, H_WINDOW, &tlv(0x06A7, &[1]))).is_err());
}

#[test]
fn a_welcome_is_fresh_claim_or_since_and_since_names_its_sequence() {
    let (_, added) = golden("receiver added, since");
    // Welcomes 1 and 2 stand alone; 3 (since) needs its sequence, which this vector lacks.
    let (fresh, fresh_octets) = golden("receiver added, fresh");
    for (value, ok) in [(0u8, false), (1, true), (2, true), (3, false), (4, false)] {
        assert_eq!(
            decoded(with(&fresh_octets, H_WELCOME, &[value])).is_ok(),
            ok,
            "welcome {value}"
        );
    }
    assert_eq!(fresh.record_type(), RECEIVER_ADDED);
    // Claim (2) is a record of its own.
    let Record::ReceiverAdded(claim) = decoded(with(&fresh_octets, H_WELCOME, &[2])).unwrap()
    else {
        panic!()
    };
    assert_eq!(claim.welcome, ReceiverWelcome::Claim);
    // H_SINCE only goes with Since, and a sequence is a number.
    assert!(decoded(plus(&fresh_octets, H_SINCE, &[7])).is_err());
    assert!(decoded(with(&added, H_SINCE, &[1, 2, 3])).is_err());
    let Record::ReceiverAdded(r) =
        decoded(with(&added, H_SINCE, &[0, 0, 0, 0, 0, 0, 1, 0])).unwrap()
    else {
        panic!()
    };
    assert_eq!(r.welcome, ReceiverWelcome::Since(256));
}

#[test]
fn flags_have_no_value_and_texts_are_bounded_utf8() {
    let (_, opened) = golden("chan opened");
    assert!(decoded(with(&opened, H_WITNESS, &[1])).is_err());
    // A witness written out as absent is the default: left out, read as false.
    let Record::ChanOpened(r) = decoded(without(&opened, H_WITNESS)).unwrap() else {
        panic!()
    };
    assert!(!r.witness);
    let (_, end) = golden("chan end");
    assert!(decoded(with(&end, H_TEXT, &[0xFF, 0xFE])).is_err());
    assert!(decoded(with(&end, H_TEXT, &vec![b'x'; 4096])).is_ok());
    assert!(matches!(
        decoded(with(&end, H_TEXT, &vec![b'x'; 4097])),
        Err(WireError::TooLarge { max: 4096, .. })
    ));
    assert!(decoded(without(&end, H_TEXT)).is_ok());
    let mut r = match golden("chan end").0 {
        Record::ChanEnd(r) => r,
        _ => panic!(),
    };
    r.text = Some("x".repeat(4097));
    assert!(Record::ChanEnd(r).encode().is_err());
}

#[test]
fn the_reasons_of_ckpt_refused_chan_end_and_read_end_are_their_own_sets() {
    let (_, refused) = golden("ckpt refused");
    // CKPT_REFUSED: SHAPES-RING §6.3's table, TooMany (132) for n over 4,096.
    for (reason, number) in [
        (CkptReason::NotYours, 134),
        (CkptReason::Malformed, 135),
        (CkptReason::EpochStale, 136),
        (CkptReason::Rewind, 137),
        (CkptReason::SpanTooBig, 138),
        (CkptReason::TooMany, 132),
        (CkptReason::ListRequired, 139),
        (CkptReason::ListDiffers, 140),
        (CkptReason::Rate, 141),
    ] {
        let Record::CkptRefused(r) = decoded(with(&refused, H_REASON, &[number as u8])).unwrap()
        else {
            panic!()
        };
        assert_eq!(r.reason, reason);
    }
    // Others are not reasons of a checkpoint: a holder's or a link's own, an unknown number.
    for number in [0u16, 1, 128, 129, 133, 142, 143, 144, 160, 255, 300] {
        assert!(
            decoded(with(&refused, H_REASON, &number.to_be_bytes())).is_err(),
            "{number}"
        );
    }
    // CHAN_END and READ_END: each its own set of the end reasons.
    let (_, chan_end) = golden("chan end");
    let (_, read_end) = golden("read end, one slot");
    let chan: &[u16] = &[143, 144, 160, 161, 165];
    let read: &[u16] = &[143, 144, 160, 162, 163, 164];
    for number in 0u16..=300 {
        assert_eq!(
            decoded(with(&chan_end, H_REASON, &number.to_be_bytes())).is_ok(),
            chan.contains(&number),
            "CHAN_END {number}"
        );
        assert_eq!(
            decoded(with(&read_end, H_REASON, &number.to_be_bytes())).is_ok(),
            read.contains(&number),
            "READ_END {number}"
        );
    }
    // A reason has to fit u16.
    assert!(decoded(with(&chan_end, H_REASON, &[0, 0, 1, 0xA0])).is_err());
    // The encoder refuses a reason the record cannot carry.
    let mut r = match golden("chan end").0 {
        Record::ChanEnd(r) => r,
        _ => panic!(),
    };
    r.reason = EndReason::SenderGone;
    assert!(Record::ChanEnd(r).encode().is_err());
    let mut r = match golden("read end, one slot").0 {
        Record::ReadEnd(r) => r,
        _ => panic!(),
    };
    r.reason = EndReason::WriterDropped;
    assert!(Record::ReadEnd(r).encode().is_err());
}

#[test]
fn a_read_end_names_a_channel_and_a_slot_or_the_whole_read() {
    let (_, one) = golden("read end, one slot");
    // The slot goes with the id.
    assert!(
        decoded(without(&one, H_ID)).is_err(),
        "a slot of no channel"
    );
    assert!(decoded(without(&one, H_SLOT)).is_ok());
    assert!(decoded(with(&one, H_SLOT, &[0, 1, 0, 0])).is_err());
    let (all, all_octets) = golden("read end, the whole read");
    assert_eq!(all.req(), Some(4));
    assert!(decoded(plus(&all_octets, H_SLOT, &[1])).is_err());
}

#[test]
fn trust_is_prompt_or_verified() {
    let (_, open) = golden("read open, one named sender");
    for (value, ok) in [(0u8, false), (1, true), (2, true), (3, false)] {
        assert_eq!(decoded(with(&open, H_TRUST, &[value])).is_ok(), ok);
    }
}

#[test]
fn the_evidence_is_channel_md_15_5s_record_and_decodes_with_its_own_reader() {
    let (_, octets) = golden("evidence");
    // The sender's evidence, with a part kept as length and hash, crosses as it is.
    let kept = ChannelEvidence::new(
        EvidenceKind::Conflict,
        ID_N,
        n("/d"),
        1,
        2,
        Bytes::from(vec![7; 200 * 1024]),
        FaceId(1),
        Bytes::new(),
        Timestamp(3),
    );
    assert!(kept.frame_digest.is_some());
    let record = Record::Evidence(Evidence {
        id: ID_N,
        evidence: kept,
    });
    let bytes = record.encode().unwrap();
    assert_eq!(decoded(bytes).unwrap(), record);
    // Not evidence, or evidence of another version, or with octets left: malformed.
    let mut changed = parts(&hx(&octets))
        .1
        .into_iter()
        .find(|(t, _)| *t == H_EVIDENCE)
        .unwrap()
        .1;
    changed[0] = 1;
    assert!(decoded(with(&octets, H_EVIDENCE, &changed)).is_err());
    changed[0] = 2;
    changed.push(0);
    assert!(decoded(with(&octets, H_EVIDENCE, &changed)).is_err());
    assert!(decoded(with(&octets, H_EVIDENCE, &[2, 1, 0])).is_err());
    assert!(decoded(with(&octets, H_EVIDENCE, &[])).is_err());
    // It names the channel it is about, once, in H_ID.
    assert!(matches!(
        decoded(without(&octets, H_ID)),
        Err(WireError::Missing { .. })
    ));
}

// -- What a Debug never says -----------------------------------------------------------------------

#[test]
fn a_key_or_a_secret_never_reaches_a_log_line() {
    for name in [
        "chan open",
        "chan opened",
        "rekey",
        "read opened, with the siblings",
        "read rekey",
    ] {
        let (record, _) = golden(name);
        let said = format!("{record:?}");
        for needle in [
            "17, 17", "34, 34", "51, 51", "68, 68", "85, 85", "119, 119", "0x11",
        ] {
            assert!(!said.contains(needle), "{name} says its secret: {said}");
        }
        assert!(
            said.contains("redacted") || said.contains("Secret(..)"),
            "{said}"
        );
    }
    assert_eq!(secret(1), secret(1));
    assert_ne!(secret(1), secret(2));
}

/// The words a holder puts in `CHAN_END`, `READ_END`, `CKPT_REFUSED` and `REFUSED` reach an app's
/// log and errors, and a hostile holder chooses them: what the app reads has no escape, control
/// or bidirectional character, and is bounded (`text::plain`, the one cleaner).
#[test]
fn the_words_of_a_holder_are_cleaned_where_they_are_decoded() {
    let hostile = "ended\u{1b}[2J\u{1b}]0;own\u{7} by\u{202e} \u{0}me\r\nnow";
    let Record::ChanEnd(mut end) = golden("chan end").0 else {
        panic!()
    };
    end.text = Some(hostile.into());
    let Ok(Record::ChanEnd(got)) = decoded(Record::ChanEnd(end).encode().unwrap()) else {
        panic!("a CHAN_END decodes");
    };
    assert_eq!(got.text.as_deref(), Some("ended by me now"));
    let Record::CkptRefused(mut refused) = golden("ckpt refused").0 else {
        panic!()
    };
    refused.text = Some(hostile.into());
    let Ok(Record::CkptRefused(got)) = decoded(Record::CkptRefused(refused).encode().unwrap())
    else {
        panic!("a CKPT_REFUSED decodes");
    };
    assert_eq!(got.text.as_deref(), Some("ended by me now"));
    let Record::ReadEnd(mut end) = golden("read end, one slot").0 else {
        panic!()
    };
    end.text = Some(format!("{hostile}{}", "x".repeat(2000)));
    let Ok(Record::ReadEnd(got)) = decoded(Record::ReadEnd(end).encode().unwrap()) else {
        panic!("a READ_END decodes");
    };
    let text = got.text.unwrap();
    assert!(text.starts_with("ended by me now"), "{text:?}");
    assert!(text.chars().count() <= 1024, "bounded: {}", text.len());
    assert!(!text.chars().any(char::is_control), "{text:?}");
}

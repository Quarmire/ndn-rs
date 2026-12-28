//! The records of the channel setup: the critical/skippable rule, the size limits and what each
//! field may hold (`cu2`). Their octets are in `corpus_tests`.

use bytes::Bytes;
use ndn_packet::Name;
use ndn_refusal::{NextStep, Reason};
use ndn_tlv::TlvWriter;

use super::*;
use crate::refusal;

pub(crate) fn n(s: &str) -> Name {
    s.parse().unwrap()
}

/// `/bob/phone/32=chan/<8 octets>`.
pub(crate) fn sender() -> Name {
    n("/bob/phone/32=chan").append([0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8])
}

pub(crate) fn ask() -> ChanAsk {
    ChanAsk {
        policy: n("/alice/32=pol/notes"),
        mode: ChannelMode::Latest,
        recipient: [0x11; 32],
        carriers: vec![carrier::DATAGRAM, carrier::STREAM],
        lifetime: 3600,
        since: Some(9),
        new: false,
        chain: vec![Bytes::from_static(&[0xC0, 0xDE, 0x01])],
    }
}

pub(crate) fn session() -> SessionRecord {
    SessionRecord {
        id: channel_id(
            &sender(),
            &n("/alice/32=pol/notes"),
            ChannelMode::Window,
            &[0xCC; 32],
        ),
        sender: sender(),
        policy: n("/alice/32=pol/notes"),
        mode: ChannelMode::Window,
        key_epoch: 2,
        key_id: [0xAA; 8],
        wrap: Bytes::from(vec![0xBB; 40]),
        aead: Aead::Aes256Gcm,
        ckpt_key: [0xCC; 32],
        carriers: vec![carrier::DATAGRAM, carrier::STREAM],
        table: vec![Bind {
            id: 1,
            name: n("/cursor/x"),
        }],
        ckpt_ms: 20,
        window: Some(Window {
            messages: 256,
            bytes: 1_048_576,
            ms: 10_000,
        }),
        lifetime: 3600,
        frame_max: 1200,
        seq: 7,
        certs: vec![Bytes::from_static(&[0xC0, 0xDE, 0x02])],
    }
}

/// The id in a session is that of its own sender, collection, mode and checkpoint key: one that names
/// another channel's is refused.
#[test]
fn a_session_cannot_name_another_channels_id() {
    let taken = |change: &dyn Fn(&mut SessionRecord)| {
        let mut record = session();
        change(&mut record);
        SessionRecord::decode(record.encode().unwrap())
    };
    assert!(taken(&|_| {}).is_ok());
    let changes: [&dyn Fn(&mut SessionRecord); 5] = [
        &|r| r.id ^= 1,
        &|r| r.sender = n("/mallory/phone/32=chan/a1a2a3a4"),
        &|r| r.policy = n("/alice/32=pol/other"),
        &|r| r.mode = ChannelMode::Reliable,
        &|r| r.ckpt_key = [0xCD; 32],
    ];
    for change in changes {
        let refused = taken(change);
        assert!(
            matches!(refused, Err(WireError::Malformed(_))),
            "{refused:?}"
        );
    }
}

pub(crate) fn refusal() -> RefusalRecord {
    RefusalRecord {
        code: RefusalCode::Busy,
        text: "ask the owner to add you as a reader".into(),
        retry_ms: 0,
    }
}

pub(crate) fn announce() -> Announce {
    Announce::Sender {
        sender: sender(),
        modes: vec![ChannelMode::Latest, ChannelMode::Window],
    }
}

/// The TLVs of the one record `wire` is, through `edit`.
fn edited(wire: &Bytes, edit: impl Fn(&mut Vec<(u64, Bytes)>)) -> Bytes {
    let mut r = TlvReader::new(wire.clone());
    let (typ, value) = r.read_tlv().unwrap();
    let (mut r, mut fields) = (TlvReader::new(value), Vec::new());
    while !r.is_empty() {
        fields.push(r.read_tlv().unwrap());
    }
    edit(&mut fields);
    let mut w = TlvWriter::new();
    w.write_nested(typ, |w| {
        for (t, v) in &fields {
            w.write_tlv(*t, v);
        }
    });
    w.finish()
}

/// `wire` with `extra` TLVs at the end of its record.
fn with_extra(wire: &Bytes, extra: &[(u64, &[u8])]) -> Bytes {
    edited(wire, |fields| {
        fields.extend(extra.iter().map(|(t, v)| (*t, Bytes::copy_from_slice(v))));
    })
}

/// `wire` without its fields of type `typ`.
fn without(wire: &Bytes, typ: u64) -> Bytes {
    edited(wire, |fields| fields.retain(|(t, _)| *t != typ))
}

/// The value of the fields of type `typ`, `value`.
fn with_value(wire: &Bytes, typ: u64, value: &[u8]) -> Bytes {
    edited(wire, |fields| {
        for (t, v) in fields.iter_mut() {
            if *t == typ {
                *v = Bytes::copy_from_slice(value);
            }
        }
    })
}

/// `cu2`: the checkpoint key is one field of exactly 32 octets.
#[test]
fn cu2_a_session_without_a_32_octet_checkpoint_key_or_with_two_is_malformed() {
    let wire = session().encode().unwrap();
    assert_eq!(SessionRecord::decode(wire.clone()).unwrap(), session());
    assert_eq!(
        SessionRecord::decode(without(&wire, S_CKPT_KEY)),
        Err(WireError::Missing("a session's checkpoint key"))
    );
    for len in [0, 31, 33] {
        assert!(
            matches!(
                SessionRecord::decode(with_value(&wire, S_CKPT_KEY, &vec![0xCC; len])),
                Err(WireError::Malformed(_))
            ),
            "{len} octets"
        );
    }
    assert_eq!(
        SessionRecord::decode(with_extra(&wire, &[(S_CKPT_KEY, &[0xCC; 32])])),
        Err(WireError::Duplicate("a session's checkpoint key"))
    );
}

/// `cu2`: an unknown odd field is told as "upgrade", every other fault as an answer that makes no
/// sense; the even types channel.md assigned and this crate does not are skipped.
#[test]
#[allow(clippy::type_complexity)]
fn cu2_an_unknown_odd_field_says_upgrade_and_an_even_one_is_skipped_in_every_record() {
    let cases: [(&str, Bytes, fn(Bytes) -> Result<(), WireError>); 4] = [
        ("ask", ask().encode().unwrap(), |b| {
            ChanAsk::decode(b).map(drop)
        }),
        ("session", session().encode().unwrap(), |b| {
            SessionRecord::decode(b).map(drop)
        }),
        ("refusal", refusal().encode(), |b| {
            RefusalRecord::decode(b).map(drop)
        }),
        ("announce", announce().encode(), |b| {
            Announce::decode(b).map(drop)
        }),
    ];
    for (what, wire, decode) in cases {
        for typ in [0x06AC, 0x06AE, 0x06B0, 0x06B2, 0x06B4, 0x06B6, 0x06BE] {
            assert_eq!(
                decode(with_extra(&wire, &[(typ, b"\x01")])),
                Ok(()),
                "{what}: {typ:#x} is skipped"
            );
        }
        // 0x0665, 0x066F and 0x0691 are heap's prefix and epochs; 0x06BF is not assigned.
        for typ in [0x0665, 0x066F, 0x0691, 0x06BF] {
            let refused = decode(with_extra(&wire, &[(typ, b"\x01")])).unwrap_err();
            assert_eq!(refused, WireError::UnknownCritical(typ), "{what}");
            assert_eq!(
                refusal::unreadable(&refused).reason,
                Reason::new(NextStep::Upgrade, 128),
                "{what}: {typ:#x}"
            );
        }
    }
    assert_eq!(
        refusal::unreadable(&WireError::Missing("a session's checkpoint key")).reason,
        Reason::new(NextStep::RetryLater, 133)
    );
}

/// `cu2`: "who sends here?" is an announce with nothing in it; half an announce is none.
#[test]
fn cu2_an_empty_announce_round_trips_and_one_with_half_its_fields_is_refused() {
    let who = Announce::Who.encode();
    assert_eq!(Announce::decode(who.clone()).unwrap(), Announce::Who);
    let full = announce().encode();
    assert_eq!(Announce::decode(full.clone()).unwrap(), announce());
    for typ in [S_SENDER, ASK_MODE] {
        assert!(matches!(
            Announce::decode(without(&full, typ)),
            Err(WireError::Missing(_))
        ));
    }
    let three = with_extra(&full, &[(ASK_MODE, &[2])]);
    assert!(Announce::decode(three.clone()).is_ok());
    assert!(matches!(
        Announce::decode(with_extra(&three, &[(ASK_MODE, &[2])])),
        Err(WireError::Duplicate(_))
    ));
    // Mode 4 is no mode here.
    assert!(matches!(
        Announce::decode(with_extra(&full, &[(ASK_MODE, &[4])])),
        Err(WireError::Malformed(_))
    ));
    let long = with_extra(&who, &[(0x06BE, &[0; ANNOUNCE_MAX])]);
    assert!(matches!(
        Announce::decode(long),
        Err(WireError::TooLarge { .. })
    ));
}

#[test]
fn an_answer_is_told_by_the_type_of_its_one_tlv() {
    assert_eq!(
        Answer::decode(session().encode().unwrap()).unwrap(),
        Answer::Session(Box::new(session()))
    );
    assert_eq!(
        Answer::decode(refusal().encode()).unwrap(),
        Answer::Refusal(refusal())
    );
    assert!(
        Answer::decode(ask().encode().unwrap()).is_err(),
        "an ask is no answer"
    );
}

#[test]
fn the_limits_hold_an_ask_of_8_kib_a_session_of_8000_octets_and_four_certificates() {
    let mut big = ask();
    big.policy = n("/x").append(vec![b'p'; 8 * 1024]);
    assert!(
        matches!(big.encode(), Err(WireError::TooLarge { max: ASK_MAX, .. })),
        "an ask over 8 KiB is not written"
    );
    let over = Bytes::from(vec![0u8; ASK_MAX + 1]);
    assert!(matches!(
        ChanAsk::decode(over),
        Err(WireError::TooLarge { .. })
    ));
    for (what, chain) in [
        ("five certificates", vec![Bytes::from_static(&[1]); 5]),
        ("one over 4,096", vec![Bytes::from(vec![1; 4097])]),
        ("over 6,144 in all", vec![Bytes::from(vec![1; 3500]); 2]),
    ] {
        let many = ChanAsk { chain, ..ask() };
        assert!(
            matches!(many.encode(), Err(WireError::TooLarge { .. })),
            "{what}"
        );
    }

    let mut s = session();
    s.certs = vec![Bytes::from(vec![9; 4096]), Bytes::from(vec![9; 2048])];
    s.sender = n("/bob").append(vec![b'd'; 2000]);
    assert!(
        matches!(
            s.encode(),
            Err(WireError::TooLarge {
                max: SESSION_MAX,
                ..
            })
        ),
        "a session over 8,000 octets is not written"
    );
    let mut table = session();
    table.table = (0..65).map(|id| Bind { id, name: n("/a") }).collect();
    assert!(matches!(
        table.encode(),
        Err(WireError::TooMany { max: 64, .. })
    ));
}

#[test]
fn a_refusal_text_is_cut_to_256_octets_and_a_longer_one_is_refused() {
    let mut r = refusal();
    r.text = "é".repeat(200);
    let wire = r.encode();
    let back = RefusalRecord::decode(wire.clone()).unwrap();
    assert!(back.text.len() <= TEXT_MAX && back.text.chars().all(|c| c == 'é'));
    assert_eq!(
        back.text.len(),
        256,
        "cut at a character boundary, 256 octets of 2-octet letters"
    );
    assert!(matches!(
        RefusalRecord::decode(with_value(&wire, R_TEXT, &[b'a'; 257])),
        Err(WireError::TooLarge { max: TEXT_MAX, .. })
    ));
}

#[test]
fn a_record_missing_a_field_or_naming_an_unknown_code_is_refused() {
    let refusal = refusal().encode();
    for code in [0, 1, 4, 6, 7, 8] {
        assert!(
            matches!(
                RefusalRecord::decode(with_value(&refusal, R_CODE, &[code])),
                Err(WireError::Malformed(_))
            ),
            "refusal code {code}"
        );
    }
    let wire = ask().encode().unwrap();
    for mode in [0, 4, 5] {
        assert!(matches!(
            ChanAsk::decode(with_value(&wire, ASK_MODE, &[mode])),
            Err(WireError::Malformed(_))
        ));
    }
    for typ in [
        ASK_SPACE,
        ASK_MODE,
        ASK_RECIPIENT,
        ASK_CARRIERS,
        ASK_LIFETIME,
    ] {
        assert!(
            matches!(
                ChanAsk::decode(without(&wire, typ)),
                Err(WireError::Missing(_))
            ),
            "{typ:#x}"
        );
    }
    // The same field twice is ambiguous.
    assert!(matches!(
        ChanAsk::decode(with_extra(&wire, &[(ASK_LIFETIME, &[60])])),
        Err(WireError::Duplicate(_))
    ));
}

/// Checkpoints ride the stream and nothing unproven stays shown, so an ask names the stream and
/// a session a period; a session names at least one carrier.
#[test]
fn an_ask_names_the_stream_and_a_session_a_period_of_1_to_2000_ms_and_a_carrier() {
    let wire = ask().encode().unwrap();
    for bad in [&[][..], &[1], &[1, 5]] {
        assert!(matches!(
            ChanAsk::decode(with_value(&wire, ASK_CARRIERS, bad)),
            Err(WireError::Malformed(_))
        ));
    }
    assert!(ChanAsk::decode(with_value(&wire, ASK_CARRIERS, &[2])).is_ok());
    let wire = session().encode().unwrap();
    for (ms, ok) in [(0u64, false), (1, true), (2_000, true), (2_001, false)] {
        let wire = with_value(&wire, S_CKPT_MS, &ms.to_be_bytes());
        assert_eq!(SessionRecord::decode(wire).is_ok(), ok, "{ms} ms");
    }
    assert!(matches!(
        SessionRecord::decode(without(&wire, S_CARRIER)),
        Err(WireError::Missing(_))
    ));
}

/// A session's lifetime is what a receiver counts on its clock: a hostile sender's `2^63` must not
/// reach the arithmetic of the session store.
#[test]
fn a_lifetime_outside_a_minute_and_an_hour_is_refused_in_an_ask_and_a_session() {
    let (a, s) = (ask().encode().unwrap(), session().encode().unwrap());
    for (seconds, ok) in [
        (0, false),
        (59, false),
        (60, true),
        (3_600, true),
        (3_601, false),
        (86_400, false),
        (1 << 63, false),
        (u64::MAX, false),
    ] {
        let octets = seconds.to_be_bytes();
        let asked = ChanAsk::decode(with_value(&a, ASK_LIFETIME, &octets));
        let given = SessionRecord::decode(with_value(&s, S_LIFETIME, &octets));
        assert_eq!((asked.is_ok(), given.is_ok()), (ok, ok), "{seconds} s");
    }
}

#[test]
fn an_ask_that_holds_no_session_says_so_in_one_empty_even_field() {
    let plain = ask().encode().unwrap();
    assert!(!ChanAsk::decode(plain.clone()).unwrap().new);
    let mut said = ask();
    said.new = true;
    let wire = said.encode().unwrap();
    assert_eq!(ChanAsk::decode(wire.clone()).unwrap(), said);
    // It has no value.
    assert!(matches!(
        ChanAsk::decode(with_extra(&plain, &[(ASK_NEW, &[1])])),
        Err(WireError::Malformed(_))
    ));
    // Twice is ambiguous, as any field.
    assert!(matches!(
        ChanAsk::decode(with_extra(&wire, &[(ASK_NEW, &[])])),
        Err(WireError::Duplicate(_))
    ));
}

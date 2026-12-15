//! The hint record's bytes, and what a short code leaves to it (SHAPES-R10 cases
//! 3 and 5's wire half). The short code's text and the hint names are tested in
//! ndn-pair-code.

use bytes::Bytes;
use ndn_foundation_types::Name;
use ndn_heap::Timestamp;
use ndn_pair_code::{Contact, HintCandidate, HintKind, ShortCode, hint_name, hint_token};
use ndn_tlv::TlvWriter;

use crate::policy::IntroRefusal;
use crate::wire::{HintRecord, OFFER_ID_LEN, offer_name, tlv};

fn n(s: &str) -> Name {
    s.parse().expect("a valid name")
}

fn secret() -> [u8; 16] {
    core::array::from_fn(|i| (i * 17 + 3) as u8)
}

fn whole() -> [u8; 32] {
    core::array::from_fn(|i| (i * 7 + 1) as u8)
}

fn named() -> ShortCode {
    ShortCode {
        device: n("/alice/member/laptop"),
        contact: Some(Contact::Address("192.0.2.7:4433".parse().unwrap())),
        secret: secret(),
        fingerprint: whole()[..10].to_vec(),
    }
}

/// A short code names no offer, only a device and a secret: the offer is named
/// by the signed hint record at the token's name, so nothing of the offer's name
/// (an id, a sequence number) is in the line.
#[test]
fn a_short_code_names_the_device_and_the_secret_not_the_offer() {
    let device = n("/alice/member/laptop");
    let text = named().encode().unwrap();
    assert!(
        !text.contains("32=intro") && !text.contains("/offer/"),
        "{text}"
    );
    let back = ShortCode::parse(&text, false).unwrap();
    assert_eq!(back.device, device);
    assert_eq!(back.secret, secret());
    // The record that names the offer is found by device and secret alone.
    let at = hint_name(&back.device, &hint_token(&back.secret));
    assert_eq!(at, hint_name(&device, &hint_token(&secret())));
    let offer = offer_name(&device, &[0xEE; OFFER_ID_LEN]);
    assert!(!text.contains(&offer.to_string()));
}

fn offered() -> HintRecord {
    HintRecord::Offered {
        offer: offer_name(&n("/alice/member/laptop"), &[3; OFFER_ID_LEN]),
        key: [0x42; 32],
        candidates: vec![
            HintCandidate {
                kind: HintKind::Host,
                addr: "192.0.2.7:4433".parse().unwrap(),
            },
            HintCandidate {
                kind: HintKind::Reflexive,
                addr: "[2001:db8::7]:4433".parse().unwrap(),
            },
        ],
        relays: vec![n("/alice/node/relay-1"), n("/alice/node/relay-2")],
        until: Timestamp(1_700_000_000_000),
        credentials: vec![Bytes::from_static(&[0x06, 0x01, 0xAA])],
    }
}

/// A hint record and a gone mark read back as they were made.
#[test]
fn hint_records_round_trip() {
    let record = offered();
    assert_eq!(HintRecord::decode(record.encode(), false).unwrap(), record);
    for why in [IntroRefusal::Expired, IntroRefusal::Closed] {
        let gone = HintRecord::Gone {
            why,
            credentials: vec![Bytes::from_static(&[0x06, 0x01, 0xAA])],
        };
        assert_eq!(HintRecord::decode(gone.encode(), false).unwrap(), gone);
    }
}

/// A gone mark carries the inviter's credentials, so that it is verified as a
/// record is; one without them, or with anything of a record beside them, is
/// refused.
#[test]
fn a_gone_mark_carries_credentials_and_nothing_of_a_record() {
    let creds = |w: &mut TlvWriter| w.write_tlv(tlv::CREDENTIALS, &[0x06, 0x01, 0xAA]);
    let record = |fields: &dyn Fn(&mut TlvWriter)| {
        let mut w = TlvWriter::new();
        w.write_nested(tlv::INTRO_HINT, |w| fields(w));
        w.finish()
    };
    assert!(
        HintRecord::decode(record(&|w| w.write_tlv(tlv::HINT_GONE, &[4])), false).is_err(),
        "a gone mark with no credentials is read as one that proves nothing"
    );
    assert!(
        HintRecord::decode(
            record(&|w| {
                w.write_tlv(tlv::HINT_GONE, &[4]);
                creds(w);
                w.write_tlv(ndn_pair_code::tlv::LINK_KEY, &[0x42; 32]);
            }),
            false
        )
        .is_err(),
        "a gone mark carries nothing of a record but the credentials"
    );
    assert!(
        HintRecord::decode(
            record(&|w| {
                w.write_tlv(tlv::HINT_GONE, &[4]);
                creds(w);
            }),
            false
        )
        .is_ok()
    );
}

/// A record without what it needs, with too much, or with another refusal is
/// refused; loopback candidates are dropped unless the policy allows.
#[test]
fn malformed_hint_records_are_refused() {
    let record = |fields: &dyn Fn(&mut TlvWriter)| {
        let mut w = TlvWriter::new();
        w.write_nested(tlv::INTRO_HINT, |w| fields(w));
        w.finish()
    };
    assert!(HintRecord::decode(record(&|_| {}), false).is_err(), "empty");
    assert!(
        HintRecord::decode(
            record(&|w| {
                w.write_nested(tlv::HINT_GONE, |w| w.write_raw(&[0x01]));
                w.write_tlv(tlv::CREDENTIALS, &[0x06, 0x01, 0xAA]);
            }),
            false
        )
        .is_err(),
        "a gone mark is an integer"
    );
    for code in [1u8, 2, 5, 6, 9] {
        assert!(
            HintRecord::decode(
                record(&|w| {
                    w.write_tlv(tlv::HINT_GONE, &[code]);
                    w.write_tlv(tlv::CREDENTIALS, &[0x06, 0x01, 0xAA]);
                }),
                false
            )
            .is_err(),
            "gone {code}"
        );
    }
    let not_a_record = Bytes::from_static(&[0x05, 0x00]);
    assert!(HintRecord::decode(not_a_record, false).is_err());
    let HintRecord::Offered { candidates, .. } = HintRecord::decode(
        {
            let mut r = offered();
            if let HintRecord::Offered { candidates, .. } = &mut r {
                candidates.push(HintCandidate {
                    kind: HintKind::Host,
                    addr: "127.0.0.1:4433".parse().unwrap(),
                });
            }
            r.encode()
        },
        false,
    )
    .unwrap() else {
        panic!("a record");
    };
    assert_eq!(candidates.len(), 2, "loopback passed over");
}

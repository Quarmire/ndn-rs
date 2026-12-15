//! The pairing code's golden vectors (SHAPES-R2R3 §4: c46–c48, also the conformance suite's) and
//! the records' reading rules. The octets were computed independently of this crate (a plain
//! TLV writer, HMAC-SHA256, BIP39 and RFC 8032 Ed25519), so a change here is a change of the wire.

use std::net::SocketAddr;

use bytes::Bytes;
use ndn_packet::encode::DataBuilder;
use ndn_packet::tlv_type::SELF_CERTIFYING;
use ndn_packet::{Name, NameComponent};
use ndn_pair_code::{Contact, HintCandidate, HintKind, LinkHint, ShortCode, ShortError};
use ndn_security::{Ed25519Signer, Signer};

use super::wire::{PairGone, PairGoneReason, PairHint, PairMode, PairRecord, PairRole, tlv};
use super::*;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn name(s: &str) -> Name {
    s.parse().expect("a name")
}

// ---- c46: the code and what it derives --------------------------------------------------------

const S: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
/// SHA-256 of the Ed25519 public key of seed `[0xA5; 32]` (`29e5833a…9d55`).
const ANCHOR_FP: &str = "a1d577350a959ecd921460e0ed89bd14c1d88583028bb71b7088885da5b55105";
const KEYED_FP: &str = "87e1694ced7d28f3009a";
const PAYLOAD: &str = "000102030405060708090a0b0c0d0e0f87e1694ced7d28f3009a";
const CHECKSUM: u16 = 0x61c;
const WORDS: &str = "abandon amount liar amount expire adjust cage candy arch gather drum business \
                     lawn regret crisp quick cigar object charge seminar";
const BOUND: &str = "/ann/CA 192.0.2.7:6363";
const T: &str = "2a3c513f7461bdd0b075cbd54c996d5c";
const UNTIL: u64 = 1_767_225_600;
const K: &str = "member-4356126173d77cdbbcc6da9755f95a75-until1767225600";

fn anchor() -> [u8; 32] {
    unhex(ANCHOR_FP).try_into().unwrap()
}

fn contact() -> Contact {
    Contact::Address("192.0.2.7:6363".parse::<SocketAddr>().unwrap())
}

#[test]
fn c46_a_fixed_secret_and_anchor_give_the_golden_code_and_tokens() {
    let anchor_pub = Ed25519Signer::from_seed(&[0xA5; 32], name("/a")).public_key_bytes();
    assert_eq!(
        hex(&anchor_pub),
        "29e5833a915a6429a4e3a7948475c338ef436eb82be89c92f059704403db9d55"
    );
    assert_eq!(
        hex(&ndn_pair_code::keyed_fingerprint(&S, &anchor())),
        KEYED_FP
    );
    let code = pairing_code(name("/ann/CA"), contact(), S, &anchor());
    assert_eq!(hex(&code.fingerprint), KEYED_FP);
    let built = payload(&code.secret, &code.fingerprint);
    assert_eq!(hex(&built), PAYLOAD);
    let (secret, fp) = split_payload(&built).expect("a payload of 26 octets splits");
    assert_eq!((secret, fp), (S, &unhex(KEYED_FP)[..]));
    // The 12-bit checksum, as ndn-trust-envelope's words make it (the last 12 bits the words carry).
    let words: Vec<&str> = WORDS.split_whitespace().collect();
    assert_eq!(words.len(), 20);
    let text = code.encode().expect("the code writes");
    assert_eq!(text, format!("{BOUND} {}", words.join(" ")));
    let list = ndn_trust_envelope::words::decode_checked(&words.join(" "), BOUND)
        .expect("the golden words read under the golden bound");
    assert_eq!(hex(&list), PAYLOAD);
    let last = |w: &str| {
        (0u16..2048)
            .find(|&i| bip39_word(i) == w)
            .expect("a BIP39 word")
    };
    let n = (u32::from(last(words[18])) << 11) | u32::from(last(words[19]));
    assert_eq!((n & 0xfff) as u16, CHECKSUM);
    assert_eq!(hex(&hint_token(&S)), T);
    assert_eq!(
        hint_record_name(&name("/ann/CA"), &S),
        ndn_pair_code::hint_name(&name("/ann/CA"), &unhex(T).try_into().unwrap())
    );
    assert_eq!(enrolment_token(&S, PairRole::Member, UNTIL), K);
    assert!(enrolment_token(&S, PairRole::Guest, UNTIL).starts_with("guest-4356126173d77cdb"));
    let read = ShortCode::parse(&text, false).expect("the golden code reads");
    assert_eq!(read, code);
    assert_eq!(pairing_namespace(&read.device), Some(name("/ann")));
}

/// The BIP39 English word at `i`, through the one list ndn-trust-envelope uses: the 24-word
/// codec puts the first 11 bits of its 32 octets in its first word.
fn bip39_word(i: u16) -> String {
    let mut octets = [0u8; 32];
    octets[0] = (i >> 3) as u8;
    octets[1] = ((i & 7) << 5) as u8;
    ndn_trust_envelope::words::encode(&octets)
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned()
}

#[test]
fn a_pairing_code_reads_as_a_short_code_named_and_self_certifying() {
    let named = format!("{BOUND} {WORDS}");
    let code = ShortCode::parse(&named, false).expect("/ann/CA reads");
    assert_eq!(code.device, name("/ann/CA"));
    assert_eq!(code.contact, Some(contact()));
    assert_eq!(code.secret, S);
    assert!(code.matches(&anchor()));

    // A self-certifying namespace: its CA prefix is /user/161=<fp>/CA, the code has 36 words and
    // writes the component 161=*.
    let fp = anchor();
    let ca = Name::from_components([
        NameComponent::generic(Bytes::from_static(b"user")),
        NameComponent::new(SELF_CERTIFYING, Bytes::copy_from_slice(&fp)),
        NameComponent::generic(Bytes::from_static(b"CA")),
    ]);
    let code = pairing_code(ca.clone(), contact(), S, &fp);
    assert_eq!(code.fingerprint, fp.to_vec());
    let text = code.encode().unwrap();
    assert!(text.starts_with("/user/161=*/CA 192.0.2.7:6363 "), "{text}");
    assert_eq!(ShortCode::word_count(&text), 36);
    let read = ShortCode::parse(&text, false).expect("/user/161=*/CA reads");
    assert_eq!(read.device, ca);
    assert!(read.matches(&fp));
    let mut ns = ca.components().to_vec();
    ns.pop();
    assert_eq!(
        pairing_namespace(&read.device),
        Some(Name::from_components(ns))
    );

    // The same refusals as any short code: a typo in the bound text is a checksum miss.
    assert_eq!(
        ShortCode::parse(&named.replacen("/ann/CA", "/anm/CA", 1), false),
        Err(ShortError::Checksum)
    );
}

#[test]
fn only_a_name_ending_in_ca_is_a_pairing_code() {
    assert_eq!(pairing_namespace(&name("/ann/CA")), Some(name("/ann")));
    assert_eq!(pairing_namespace(&name("/ann/member/laptop")), None);
    assert_eq!(pairing_namespace(&name("/CA")), None);
    assert_eq!(pairing_namespace(&name("/ann/ca")), None);
}

#[test]
fn the_labels_are_the_wires() {
    assert_eq!(HINT_LABEL, b"ndn-namespace/pair/hint/1");
    assert_eq!(TOKEN_LABEL, b"ndn-namespace/pair/token/1");
    assert_ne!(hint_token(&S), ndn_pair_code::hint_token(&S));
    assert_eq!(DEFAULT_TTL.as_secs(), 5 * 60);
    assert_eq!((TTL_MIN.as_secs(), TTL_MAX.as_secs()), (60, 60 * 60));
}

// ---- c47, c48: the records --------------------------------------------------------------------

const CTX: &str = "0638070a0803616e6e0803637478150363747816031b010017203778fb81a42257972a5d853fc4\
                   899e4f8422d2a689ecec53e91609eadc189f51";
const CERT: &str = "064107120803616e6e0802434108034b455908026b3115046365727416031b010017201fd5e9\
                    6508aeaeb978469ddbc770eeb4f86b2c262350b635fd22776456e4a49a";
const HINT: &str = "fd0841d3fd0845046955b900fd08470101fd08490102fd08500570686f6e65fd084b3a063807\
                    0a0803616e6e0803637478150363747816031b010017203778fb81a42257972a5d853fc4899e\
                    4f8422d2a689ecec53e91609eadc189f51fd084d43064107120803616e6e0802434108034b45\
                    5908026b3115046365727416031b010017201fd5e96508aeaeb978469ddbc770eeb4f86b2c26\
                    2350b635fd22776456e4a49afd08522ffd05b0202222222222222222222222222222222222222\
                    222222222222222222222222222fd05b20701c633640418db";
const HINT_MIN: &str = "fd084197fd0845046955b900fd08470102fd08490101fd084b3a0638070a0803616e6e08\
                        03637478150363747816031b010017203778fb81a42257972a5d853fc4899e4f8422d2a6\
                        89ecec53e91609eadc189f51fd084d43064107120803616e6e0802434108034b45590802\
                        6b3115046365727416031b010017201fd5e96508aeaeb978469ddbc770eeb4f86b2c2623\
                        50b635fd22776456e4a49a";
const DATA: &str = "06fd015e07210803616e6e08024341200468696e7408102a3c513f7461bdd0b075cbd54c996d\
                    5c140319010015d7fd0841d3fd0845046955b900fd08470101fd08490102fd08500570686f6e\
                    65fd084b3a0638070a0803616e6e0803637478150363747816031b010017203778fb81a42257\
                    972a5d853fc4899e4f8422d2a689ecec53e91609eadc189f51fd084d43064107120803616e6e\
                    0802434108034b455908026b3115046365727416031b010017201fd5e96508aeaeb978469ddb\
                    c770eeb4f86b2c262350b635fd22776456e4a49afd08522ffd05b02022222222222222222222\
                    22222222222222222222222222222222222222222222fd05b20701c633640418db16191b0105\
                    1c1407120803616e6e0802434108034b455908026b3117406861f782b664c9d95cc8f22ea9eb\
                    ef8d7ca2b97353520607f3b90af2df8d06ff8612ce2a863a7f27c6697590d8374bd30ac6a9cc\
                    b808ad493a867994f281350a";
const GONE: [&str; 3] = [
    "fd08438afd084f0101fd084b3a0638070a0803616e6e0803637478150363747816031b010017203778fb81a4225797\
     2a5d853fc4899e4f8422d2a689ecec53e91609eadc189f51fd084d43064107120803616e6e0802434108034b4559\
     08026b3115046365727416031b010017201fd5e96508aeaeb978469ddbc770eeb4f86b2c262350b635fd22776456\
     e4a49a",
    "fd08438afd084f0102fd084b3a0638070a0803616e6e0803637478150363747816031b010017203778fb81a4225797\
     2a5d853fc4899e4f8422d2a689ecec53e91609eadc189f51fd084d43064107120803616e6e0802434108034b4559\
     08026b3115046365727416031b010017201fd5e96508aeaeb978469ddbc770eeb4f86b2c262350b635fd22776456\
     e4a49a",
    "fd08438afd084f0103fd084b3a0638070a0803616e6e0803637478150363747816031b010017203778fb81a4225797\
     2a5d853fc4899e4f8422d2a689ecec53e91609eadc189f51fd084d43064107120803616e6e0802434108034b4559\
     08026b3115046365727416031b010017201fd5e96508aeaeb978469ddbc770eeb4f86b2c262350b635fd22776456\
     e4a49a",
];

fn ctx() -> Bytes {
    DataBuilder::new(name("/ann/ctx"), b"ctx").build()
}

fn cert() -> Bytes {
    DataBuilder::new(name("/ann/CA/KEY/k1"), b"cert").build()
}

fn golden_hint() -> PairHint {
    PairHint {
        until: UNTIL,
        role: PairRole::Member,
        mode: PairMode::TokenThenApproval,
        device: Some(NameComponent::generic(Bytes::from_static(b"phone"))),
        context: ctx(),
        ca_cert: cert(),
        link: Some(LinkHint {
            key: [0x22; 32],
            candidates: vec![HintCandidate {
                kind: HintKind::Reflexive,
                addr: "198.51.100.4:6363".parse().unwrap(),
            }],
        }),
        lineage: Vec::new(),
    }
}

/// A hint carrying a lineage reads back as written, each Data whole, oldest first; an empty
/// `PairLineage` or one holding a non-Data is refused.
#[test]
fn a_pair_lineage_reads_back_whole() {
    let record = PairRecord::Hint(PairHint {
        lineage: vec![ctx(), cert()],
        ..golden_hint()
    });
    assert_eq!(PairRecord::decode(record.encode()).unwrap(), record);
    for value in [&[][..], &[0x07, 0x00][..]] {
        let mut w = ndn_tlv::TlvWriter::new();
        w.write_nested(tlv::PAIR_HINT, |w| {
            w.write_tlv(tlv::PAIR_UNTIL, &[1]);
            w.write_tlv(tlv::PAIR_ROLE, &[1]);
            w.write_tlv(tlv::PAIR_MODE, &[2]);
            w.write_tlv(tlv::PAIR_CONTEXT, &ctx());
            w.write_tlv(tlv::PAIR_CA_CERT, &cert());
            w.write_tlv(tlv::PAIR_LINEAGE, value);
        });
        assert!(PairRecord::decode(w.finish()).is_err());
    }
}

#[tokio::test]
async fn c47_a_fixed_pair_hint_is_the_golden_octets_and_signed_data() {
    assert_eq!(hex(&ctx()), CTX);
    assert_eq!(hex(&cert()), CERT);
    let record = PairRecord::Hint(golden_hint());
    assert_eq!(hex(&record.encode()), HINT);
    assert_eq!(record.record_type(), tlv::PAIR_HINT);
    assert_eq!(
        PairRecord::decode(Bytes::from(unhex(HINT))).unwrap(),
        record
    );

    let min = PairRecord::Hint(PairHint {
        role: PairRole::Guest,
        mode: PairMode::Token,
        device: None,
        link: None,
        ..golden_hint()
    });
    assert_eq!(hex(&min.encode()), HINT_MIN);
    assert_eq!(
        PairRecord::decode(Bytes::from(unhex(HINT_MIN))).unwrap(),
        min
    );

    let ca = Ed25519Signer::from_seed(&[0xC5; 32], name("/ann/CA/KEY/k1"));
    assert_eq!(
        hex(&ca.public_key_bytes()),
        "2db797636e323ed576e9b0e03e27cb92171a896b63e9186f0d4a43b9c7d382d1"
    );
    let at = hint_record_name(&name("/ann/CA"), &S);
    let data = wire::sign_record(at.clone(), &record, &ca).await.unwrap();
    assert_eq!(hex(&data), DATA);
    let parsed = ndn_packet::Data::decode(data).unwrap();
    assert_eq!(*parsed.name, at);
    assert!(
        ca.cert_name().is_none(),
        "the key locator is the key's name"
    );
}

#[test]
fn c48_a_gone_mark_for_each_reason_is_the_golden_octets() {
    let reasons = [
        PairGoneReason::Used,
        PairGoneReason::Withdrawn,
        PairGoneReason::Expired,
    ];
    for (reason, golden) in reasons.into_iter().zip(GONE) {
        let golden: String = golden.split_whitespace().collect();
        let record = PairRecord::Gone(PairGone {
            reason,
            context: ctx(),
            ca_cert: cert(),
        });
        assert_eq!(hex(&record.encode()), golden, "{reason:?}");
        assert_eq!(record.record_type(), tlv::PAIR_GONE);
        assert_eq!(
            PairRecord::decode(Bytes::from(unhex(&golden))).unwrap(),
            record
        );
    }
    let bad = PairRecord::Gone(PairGone {
        reason: PairGoneReason::Used,
        context: ctx(),
        ca_cert: cert(),
    })
    .encode();
    let mut bad = bad.to_vec();
    bad[8] = 4; // reason 4: no such reason
    assert!(PairRecord::decode(Bytes::from(bad)).is_err());
}

/// `record` with one more field `(typ, value)` at its end, its outer length grown to match.
fn with_field(record: &str, typ: u64, value: &[u8]) -> Bytes {
    let golden = unhex(record);
    let mut r = ndn_tlv::TlvReader::new(Bytes::from(golden));
    let (outer, inner) = r.read_tlv().unwrap();
    let mut w = ndn_tlv::TlvWriter::new();
    w.write_nested(outer, |w| {
        w.write_raw(&inner);
        w.write_tlv(typ, value);
    });
    w.finish()
}

#[test]
fn an_unknown_odd_field_is_refused_and_an_unknown_even_one_skipped() {
    let hint = PairRecord::Hint(golden_hint());
    let skipped = PairRecord::decode(with_field(HINT, 0x0856, b"later")).unwrap();
    assert_eq!(skipped, hint);
    assert_eq!(
        hex(&skipped.encode()),
        HINT,
        "the unknown even field is dropped"
    );
    assert!(PairRecord::decode(with_field(HINT, 0x0855, b"later")).is_err());
    let gone: String = GONE[0].split_whitespace().collect();
    assert!(PairRecord::decode(with_field(&gone, 0x0853, b"x")).is_err());
    assert!(PairRecord::decode(with_field(&gone, 0x0856, b"x")).is_ok());
}

#[test]
fn a_record_missing_a_field_repeating_one_or_of_another_type_is_refused() {
    // PairCaCert repeated.
    assert!(PairRecord::decode(with_field(HINT, tlv::PAIR_CA_CERT, &cert())).is_err());
    // A gone mark without its certificate, and one without its context.
    let mut w = ndn_tlv::TlvWriter::new();
    w.write_nested(tlv::PAIR_GONE, |w| {
        w.write_tlv(tlv::PAIR_GONE_REASON, &[1]);
        w.write_tlv(tlv::PAIR_CONTEXT, &ctx());
    });
    assert!(PairRecord::decode(w.finish()).is_err());
    let mut w = ndn_tlv::TlvWriter::new();
    w.write_nested(tlv::PAIR_GONE, |w| {
        w.write_tlv(tlv::PAIR_GONE_REASON, &[1]);
        w.write_tlv(tlv::PAIR_CA_CERT, &cert());
    });
    assert!(PairRecord::decode(w.finish()).is_err());
    // A context that is not a Data.
    let mut w = ndn_tlv::TlvWriter::new();
    w.write_nested(tlv::PAIR_GONE, |w| {
        w.write_tlv(tlv::PAIR_GONE_REASON, &[1]);
        w.write_tlv(tlv::PAIR_CA_CERT, b"not a data");
    });
    assert!(PairRecord::decode(w.finish()).is_err());
    // Not a pairing record, and a record with trailing octets.
    let mut w = ndn_tlv::TlvWriter::new();
    w.write_tlv(0x0845, &[1]);
    assert!(PairRecord::decode(w.finish()).is_err());
    let mut trailing = unhex(HINT);
    trailing.push(0);
    assert!(PairRecord::decode(Bytes::from(trailing)).is_err());
    // A role a code never offers (admin, here 0) and a number no role has (4).
    for role in [0u8, 4] {
        let golden = unhex(HINT);
        let mut bad = golden.clone();
        let at = golden
            .windows(4)
            .position(|w| w == [0xfd, 0x08, 0x47, 0x01])
            .unwrap();
        bad[at + 4] = role;
        assert!(PairRecord::decode(Bytes::from(bad)).is_err(), "role {role}");
    }
}

#[test]
fn a_pair_role_is_member_guest_or_node_never_admin() {
    assert_eq!(PairRole::Member.role(), ndn_cert::Role::Member);
    assert_eq!(PairRole::Guest.role(), ndn_cert::Role::Guest);
    assert_eq!(PairRole::Node.role(), ndn_cert::Role::Node);
    assert_eq!(
        PairRole::from_role(ndn_cert::Role::Node),
        Some(PairRole::Node)
    );
    assert_eq!(PairRole::from_role(ndn_cert::Role::Admin), None);
    assert_eq!(PairRole::Node.code(), 3);
    assert_eq!(PairRole::from_code(3), Some(PairRole::Node));
    assert_eq!(PairRole::from_code(0), None);
    assert!(enrolment_token(&S, PairRole::Node, UNTIL).starts_with("node-4356126173d77cdb"));
}

/// A node code's hint carries role 3 and reads back as node.
#[test]
fn a_node_hint_reads_back_as_node() {
    let golden = unhex(HINT);
    let mut node = golden.clone();
    let at = golden
        .windows(4)
        .position(|w| w == [0xfd, 0x08, 0x47, 0x01])
        .unwrap();
    node[at + 4] = 3;
    let PairRecord::Hint(hint) = PairRecord::decode(Bytes::from(node)).unwrap() else {
        panic!("a hint")
    };
    assert_eq!(hint.role, PairRole::Node);
}

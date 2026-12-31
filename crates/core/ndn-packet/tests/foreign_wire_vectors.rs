//! Golden wire-format vectors emitted by reference **ndn-cxx 0.9.0**.
//!
//! These run on every PR in `cargo test` / `cargo nextest` with zero Docker or
//! C++ dependencies, catching wire-format drift against the reference NDN C++
//! implementation for:
//! - Interest (CanBePrefix, MustBeFresh, ForwardingHint, Nonce, Lifetime,
//!   HopLimit, ApplicationParameters + ParametersSha256DigestComponent)
//! - Data (ECDSA P-256 signed, FreshnessPeriod, FinalBlockId, Content)
//! - LPv2 single envelope (Sequence, CongestionMark, Fragment)
//! - LPv2 2-fragment Data + ReassemblyBuffer round-trip
//! - LPv2 Nack (Congestion)

use std::time::Duration;

use bytes::Bytes;
use ndn_packet::lp::{LpPacket, encode_lp_packet};
use ndn_packet::meta_info::ContentType;
use ndn_packet::{Data, Interest, NackReason, Name, SignatureType};

fn decode_hex(s: &str) -> Bytes {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char).to_digit(16).expect("hex") as u8;
        let lo = (bytes[i + 1] as char).to_digit(16).expect("hex") as u8;
        out.push((hi << 4) | lo);
    }
    Bytes::from(out)
}

/// Interest emitted by ndn-cxx 0.9.0:
/// `/example/ndncxx/v1/params-sha256=77329c90...`
/// CanBePrefix=true, MustBeFresh=true, ForwardingHint=[/router/a, /router/b],
/// Nonce=0x11223344, InterestLifetime=2500ms, HopLimit=16, AppParams="hello-ndncxx".
const INTEREST_RICH: &str = "0574073708076578616d706c6508066e646e63787808027631022077329c90ab83d09e334637fb2cba6b950f87a18c5506db04b6bfc6907851a3d8210012001e1a070b0806726f75746572080161070b0806726f757465720801620a04112233440c0209c4220110240c68656c6c6f2d6e646e637878";

/// ECDSA P-256 signed Data emitted by ndn-cxx 0.9.0:
/// `/example/ndncxx/data/v=1`, ContentType=Blob, FreshnessPeriod=5000ms,
/// FinalBlockId=seg=0, Content="signed-by-ndn-cxx".
const DATA_ECDSA: &str = "06bd071a08076578616d706c6508066e646e6378780804646174613601011409190213881a0332010015117369676e65642d62792d6e646e2d63787816371b01031c32073008076578616d706c6508066e646e63787808034b45590808006418ed11f5e782080473656c663608000001a2cd01a94117483046022100bd27d5de9a9a529a10d644e19a906d0c340f9f669a1e518bec5c1e9b28ac513f0221008a78dccba5d43ae314a5a102b62ad3c8ecab2c25ce34f8314529e21349af380a";

/// LPv2 envelope emitted by ndn-cxx 0.9.0: Sequence=42, CongestionMark=1, Fragment=INTEREST_RICH.
const LP_SINGLE_INTEREST: &str = "64875108000000000000002afd0340010150760574073708076578616d706c6508066e646e63787808027631022077329c90ab83d09e334637fb2cba6b950f87a18c5506db04b6bfc6907851a3d8210012001e1a070b0806726f75746572080161070b0806726f757465720801620a04112233440c0209c4220110240c68656c6c6f2d6e646e637878";

/// 2-fragment LPv2 Data emitted by ndn-cxx 0.9.0 (Seq=100/101, FragIndex=0/1, FragCount=2).
const LP_FRAG_0: &str = "647151080000000000000064520100530102505f06bd071a08076578616d706c6508066e646e6378780804646174613601011409190213881a0332010015117369676e65642d62792d6e646e2d63787816371b01031c32073008076578616d706c6508066e646e63787808034b455908080064";
const LP_FRAG_1: &str = "647251080000000000000065520101530102506018ed11f5e782080473656c663608000001a2cd01a94117483046022100bd27d5de9a9a529a10d644e19a906d0c340f9f669a1e518bec5c1e9b28ac513f0221008a78dccba5d43ae314a5a102b62ad3c8ecab2c25ce34f8314529e21349af380a";

/// LPv2 Nack (Congestion) wrapping INTEREST_RICH emitted by ndn-cxx 0.9.0.
const LP_NACK_CONGESTION: &str = "6481fd032005fd0321013250760574073708076578616d706c6508066e646e63787808027631022077329c90ab83d09e334637fb2cba6b950f87a18c5506db04b6bfc6907851a3d8210012001e1a070b0806726f75746572080161070b0806726f757465720801620a04112233440c0209c4220110240c68656c6c6f2d6e646e637878";

#[test]
fn ndncxx_interest_rich_decodes_all_fields() {
    let raw = decode_hex(INTEREST_RICH);
    let interest = Interest::decode(raw.clone()).expect("decode ndn-cxx Interest");

    assert_eq!(interest.name.components().len(), 4);
    assert_eq!(interest.name.components()[0].value.as_ref(), b"example");
    assert_eq!(interest.name.components()[1].value.as_ref(), b"ndncxx");
    assert_eq!(interest.name.components()[2].value.as_ref(), b"v1");
    assert_eq!(interest.name.components()[3].typ, 0x02);
    assert!(interest.selectors().can_be_prefix);
    assert!(interest.selectors().must_be_fresh);
    let hint: Vec<Name> = interest
        .forwarding_hint()
        .expect("ForwardingHint present")
        .iter()
        .map(|n| (**n).clone())
        .collect();
    assert_eq!(
        hint,
        vec![
            "/router/a".parse::<Name>().unwrap(),
            "/router/b".parse::<Name>().unwrap(),
        ]
    );
    assert_eq!(interest.nonce(), Some(0x1122_3344));
    assert_eq!(interest.lifetime(), Some(Duration::from_millis(2500)));
    assert_eq!(interest.hop_limit(), Some(16));
    assert_eq!(
        interest.app_parameters().map(|b| b.as_ref()),
        Some(b"hello-ndncxx".as_slice())
    );
    assert!(interest.parameters_portion().is_some());
    assert_eq!(interest.raw(), &raw);
}

#[test]
fn ndncxx_data_ecdsa_decodes_all_fields() {
    let raw = decode_hex(DATA_ECDSA);
    let data = Data::decode(raw.clone()).expect("decode ndn-cxx Data");

    assert_eq!(data.name.components().len(), 4);
    assert_eq!(data.name.components()[0].value.as_ref(), b"example");
    assert_eq!(data.name.components()[1].value.as_ref(), b"ndncxx");
    assert_eq!(data.name.components()[2].value.as_ref(), b"data");
    assert_eq!(data.name.components()[3].typ, 0x36);

    let meta = data.meta_info().expect("MetaInfo present");
    assert_eq!(meta.content_type, ContentType::Blob);
    assert_eq!(meta.freshness_period, Some(Duration::from_millis(5000)));
    assert!(meta.final_block_id.is_some());
    assert_eq!(
        data.content().map(|c| c.as_ref()),
        Some(b"signed-by-ndn-cxx".as_slice())
    );

    let sig = data.sig_info().expect("SignatureInfo present");
    assert_eq!(sig.sig_type, SignatureType::SignatureSha256WithEcdsa);
    assert!(sig.key_locator_name().is_some());
    assert_eq!(data.raw(), &raw);
}

#[test]
fn ndncxx_lp_single_and_nack_decode_cleanly() {
    let interest_raw = decode_hex(INTEREST_RICH);

    let lp = LpPacket::decode(decode_hex(LP_SINGLE_INTEREST)).expect("decode ndn-cxx LP single");
    assert_eq!(lp.sequence, Some(42));
    assert_eq!(lp.congestion_mark, Some(1));
    assert!(!lp.is_fragmented());
    assert_eq!(lp.fragment.as_ref(), Some(&interest_raw));

    // Re-wrap with ndn-rs and ensure ndn-rs decodes it identically.
    let rewrapped = LpPacket::decode(encode_lp_packet(&interest_raw)).expect("decode rewrapped LP");
    assert_eq!(rewrapped.fragment.as_ref(), Some(&interest_raw));

    let nack = LpPacket::decode(decode_hex(LP_NACK_CONGESTION)).expect("decode ndn-cxx LP Nack");
    assert_eq!(
        nack.nack.as_ref().map(|n| n.reason),
        Some(Some(NackReason::Congestion))
    );
    assert_eq!(nack.fragment.as_ref(), Some(&interest_raw));
}

#[test]
fn ndncxx_lp_fragments_decode_headers_and_reassemble() {
    let f0 = LpPacket::decode(decode_hex(LP_FRAG_0)).expect("decode frag 0");
    let f1 = LpPacket::decode(decode_hex(LP_FRAG_1)).expect("decode frag 1");
    assert!(f0.is_fragmented());
    assert!(f1.is_fragmented());
    assert_eq!(
        (f0.sequence, f0.frag_index, f0.frag_count),
        (Some(100), Some(0), Some(2))
    );
    assert_eq!(
        (f1.sequence, f1.frag_index, f1.frag_count),
        (Some(101), Some(1), Some(2))
    );

    let b0 = f0.fragment.unwrap();
    let b1 = f1.fragment.unwrap();
    let expected = decode_hex(DATA_ECDSA);

    let mut concat = Vec::with_capacity(b0.len() + b1.len());
    concat.extend_from_slice(&b0);
    concat.extend_from_slice(&b1);
    assert_eq!(Bytes::from(concat), expected);

    #[cfg(feature = "std")]
    {
        let base0 = f0.sequence.unwrap() - f0.frag_index.unwrap();
        let base1 = f1.sequence.unwrap() - f1.frag_index.unwrap();
        assert_eq!(
            base0, base1,
            "ndn-cxx fragments share base_seq = seq - frag_index"
        );
        let mut buf = ndn_packet::fragment::ReassemblyBuffer::new(Duration::from_secs(5));
        assert!(buf.process(0, base0, 0, 2, b0).is_none());
        let reassembled = buf
            .process(0, base1, 1, 2, b1)
            .expect("second fragment completes Data");
        assert_eq!(reassembled, expected);
    }
}

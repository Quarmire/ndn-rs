//! Golden NDN Certificate Format v2 & ECDSA P-256 Data signature vectors
//! emitted by reference **ndn-cxx 0.9.0**.
//!
//! Runs on every PR without Docker or C++: proves `ndn-security` decodes and
//! cryptographically verifies real `ndn-cxx`-signed certificates and Data
//! packets, and rejects tampered copies.

use bytes::Bytes;
use ndn_packet::{Data, SignatureType};
use ndn_security::Certificate;
use ndn_security::verifier::{VerifyOutcome, verify_public_key_signature};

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

/// Self-signed ECDSA P-256 Certificate Format v2 emitted by ndn-cxx 0.9.0:
/// `/example/ndncxx/KEY/%00d%18%ED%11%F5%E7%82/self/v=1798735767873`
const CERT_V2_ECDSA: &str = "06fd0135073008076578616d706c6508066e646e63787808034b45590808006418ed11f5e782080473656c663608000001a2cd01a941140918010219040036ee80155b3059301306072a8648ce3d020106082a8648ce3d030107034200041f8817102ea0f6d26af74e7161001a5744c98f7f7b86a5b525dc5158298b0337fa2d74b6c0e12a250ad389a8359a0ee4050fa1345b4e1679c8de43b4d72a01ed16511b01031c22072008076578616d706c6508066e646e63787808034b45590808006418ed11f5e782fd00fd26fd00fe0f323032363132333154313634393237fd00ff0f323034363132323654313634393237174630440220592165751052fff8172ee07ca6aaab94f1cf0256dfdda98394b3a49636ebceda022030aefeaf16311af7633b690a42019c1f982e8659b45a115d454cf0a8128235bc";

/// ECDSA P-256 Data signed by `CERT_V2_ECDSA` in ndn-cxx 0.9.0:
/// `/example/ndncxx/data/v=1`, Content="signed-by-ndn-cxx".
const DATA_ECDSA: &str = "06bd071a08076578616d706c6508066e646e6378780804646174613601011409190213881a0332010015117369676e65642d62792d6e646e2d63787816371b01031c32073008076578616d706c6508066e646e63787808034b45590808006418ed11f5e782080473656c663608000001a2cd01a94117483046022100bd27d5de9a9a529a10d644e19a906d0c340f9f669a1e518bec5c1e9b28ac513f0221008a78dccba5d43ae314a5a102b62ad3c8ecab2c25ce34f8314529e21349af380a";

#[test]
fn ndncxx_cert_v2_and_signed_data_cryptographically_verify_and_reject_tamper() {
    let cert_data = Data::decode(decode_hex(CERT_V2_ECDSA)).expect("decode ndn-cxx cert Data");
    let cert = Certificate::decode(&cert_data).expect("decode ndn-cxx Certificate v2");

    assert_eq!(cert.sig_type, SignatureType::SignatureSha256WithEcdsa);
    assert!(cert.valid_from > 0 && cert.valid_until > cert.valid_from);
    assert_eq!(cert.name.components().len(), 6);
    assert_eq!(cert.name.components()[2].value.as_ref(), b"KEY");
    assert_eq!(cert.name.components()[4].value.as_ref(), b"self");

    // 1. Self-signature on the ndn-cxx Certificate v2 must verify.
    let cert_sig = cert_data.sig_value();
    let cert_check = verify_public_key_signature(
        cert.sig_type,
        cert_data.signed_region(),
        cert_sig,
        &cert.public_key,
    )
    .expect("cert signature verification call");
    assert_eq!(
        cert_check,
        VerifyOutcome::Valid,
        "ndn-cxx 0.9.0 self-signed ECDSA P-256 cert must verify"
    );

    // 2. Data signed by that ndn-cxx certificate must verify.
    let data = Data::decode(decode_hex(DATA_ECDSA)).expect("decode ndn-cxx signed Data");
    let data_sig = data.sig_value();
    let data_sig_type = data.sig_info().expect("SignatureInfo").sig_type;
    assert_eq!(data_sig_type, SignatureType::SignatureSha256WithEcdsa);
    let data_check = verify_public_key_signature(
        data_sig_type,
        data.signed_region(),
        data_sig,
        &cert.public_key,
    )
    .expect("data signature verification call");
    assert_eq!(
        data_check,
        VerifyOutcome::Valid,
        "ndn-cxx 0.9.0 ECDSA P-256 signed Data must verify"
    );

    // 3. Flipping one bit inside the signed content must fail verification.
    let mut tampered = data.signed_region().to_vec();
    let needle = b"signed-by-ndn-cxx";
    let pos = tampered
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("content present in signed_region");
    tampered[pos] ^= 0x01;
    let tampered_check =
        verify_public_key_signature(data_sig_type, &tampered, data_sig, &cert.public_key)
            .expect("tampered signature verification call");
    assert_eq!(
        tampered_check,
        VerifyOutcome::Invalid,
        "1-bit tamper in ndn-cxx signed Data must be rejected"
    );
}

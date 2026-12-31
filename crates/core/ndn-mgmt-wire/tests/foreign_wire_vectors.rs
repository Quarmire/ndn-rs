//! Golden NFD Management wire vectors emitted by reference **ndn-cxx 0.9.0**.
//!
//! Verified on every PR without Docker: decodes reference `ControlParameters`
//! and `ControlResponse` TLVs and checks field fidelity and round-trip wire
//! encoding.

use bytes::Bytes;
use ndn_mgmt_wire::{ControlParameters, ControlResponse};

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

/// ndn-cxx 0.9.0 `ControlParameters`: faces/create
/// Uri="udp4://192.0.2.1:6363", FacePersistency=Persistent(0), Mtu=1400.
const MGMT_CP_FACE_CREATE: &str =
    "681e7215756470343a2f2f3139322e302e322e313a3633363385010089020578";

/// ndn-cxx 0.9.0 `ControlParameters`: rib/register
/// Name="/ndn/org/example", FaceId=257, Origin=0 (APP), Cost=15, Flags=3,
/// ExpirationPeriod=60000ms.
const MGMT_CP_RIB_REGISTER: &str =
    "6826071308036e646e08036f726708076578616d706c65690201016f01006a010f6c01036d02ea60";

/// ndn-cxx 0.9.0 `ControlResponse`: 200 "OK" with MGMT_CP_RIB_REGISTER body.
const MGMT_CR_OK: &str = "652f6601c867024f4b6826071308036e646e08036f726708076578616d706c65690201016f01006a010f6c01036d02ea60";

/// ndn-cxx 0.9.0 `ControlResponse`: 403 "Forbidden" (empty body).
const MGMT_CR_FORBIDDEN: &str = "650f660201936709466f7262696464656e";

#[test]
fn ndncxx_control_parameters_face_create_roundtrips() {
    let raw = decode_hex(MGMT_CP_FACE_CREATE);
    let cp = ControlParameters::decode(raw.clone()).expect("decode faces/create ControlParameters");
    assert_eq!(cp.uri.as_deref(), Some("udp4://192.0.2.1:6363"));
    assert_eq!(cp.face_persistency, Some(0));
    assert_eq!(cp.mtu, Some(1400));

    let reencoded = cp.encode();
    let decoded_again = ControlParameters::decode(reencoded).expect("re-decode faces/create");
    assert_eq!(decoded_again, cp);
}

#[test]
fn ndncxx_control_parameters_rib_register_roundtrips() {
    let raw = decode_hex(MGMT_CP_RIB_REGISTER);
    let cp = ControlParameters::decode(raw.clone()).expect("decode rib/register ControlParameters");
    assert_eq!(
        cp.name.as_ref().map(ToString::to_string).as_deref(),
        Some("/ndn/org/example")
    );
    assert_eq!(cp.face_id, Some(257));
    assert_eq!(cp.origin, Some(0));
    assert_eq!(cp.cost, Some(15));
    assert_eq!(cp.flags, Some(0x03));
    assert_eq!(cp.expiration_period, Some(60_000));

    let reencoded = cp.encode();
    let decoded_again = ControlParameters::decode(reencoded).expect("re-decode rib/register");
    assert_eq!(decoded_again, cp);
}

#[test]
fn ndncxx_control_responses_decode_and_match_wire() {
    let ok_raw = decode_hex(MGMT_CR_OK);
    let ok = ControlResponse::decode(ok_raw.clone()).expect("decode 200 OK ControlResponse");
    assert_eq!(ok.status_code, 200);
    assert_eq!(ok.status_text, "OK");
    let body = ok.body.as_ref().expect("200 OK carries ControlParameters");
    assert_eq!(body.face_id, Some(257));
    assert_eq!(body.cost, Some(15));
    assert_eq!(
        ControlResponse::decode(ok.encode()).expect("re-decode 200 OK"),
        ok
    );

    let err_raw = decode_hex(MGMT_CR_FORBIDDEN);
    let err = ControlResponse::decode(err_raw.clone()).expect("decode 403 ControlResponse");
    assert_eq!(err.status_code, 403);
    assert_eq!(err.status_text, "Forbidden");
    assert!(err.body.is_none());
    assert_eq!(
        err.encode(),
        err_raw,
        "403 Forbidden wire must match ndn-cxx byte-for-byte"
    );
}

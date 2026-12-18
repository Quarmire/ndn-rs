//! c1: the frozen wire corpus. A fixed Ed25519 key and fixed inputs give one signed Data
//! (deterministic, compared whole) and one signed Interest (compared whole except the four
//! values its random nonces decide), plus the wire `u16` of each class's `n = 0` reason.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::{Data, Interest, Name};
use ndn_refusal::{NextStep, Reason};
use ndn_security::{Ed25519Signer, Ed25519Verifier, VerifyOutcome};
use ndn_signer::{LocalSigner, PacketSigner};

const SEED: [u8; 32] = [0x42; 32];
const SIGNATURE_TIME_MS: u64 = 1_765_000_000_000;

fn name(s: &str) -> Name {
    s.parse().unwrap()
}

fn signer() -> (LocalSigner<Ed25519Signer>, [u8; 32]) {
    let key = Ed25519Signer::from_seed(&SEED, name("/ndn-signer/corpus/KEY/k1"));
    let public = key.public_key_bytes();
    (LocalSigner::new(Arc::new(key)), public)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    let text: String = text.split_whitespace().collect();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// The frozen file, or a failure that shows the bytes to freeze.
fn frozen(file: &str, fresh: &[u8]) -> Vec<u8> {
    let path = format!("{}/tests/corpus/{file}", env!("CARGO_MANIFEST_DIR"));
    match std::fs::read_to_string(&path) {
        Ok(text) => unhex(&text),
        Err(e) => panic!(
            "{path}: {e}. Freeze it only for a new corpus entry; its bytes are:\n{}",
            hex(fresh)
        ),
    }
}

/// One TLV header: (type, header length, value length).
fn header(b: &[u8]) -> (u64, usize, usize) {
    fn varnum(b: &[u8]) -> (u64, usize) {
        match b[0] {
            0xFD => (u64::from(u16::from_be_bytes([b[1], b[2]])), 3),
            0xFE => (u64::from(u32::from_be_bytes([b[1], b[2], b[3], b[4]])), 5),
            0xFF => (u64::from_be_bytes(b[1..9].try_into().unwrap()), 9),
            v => (u64::from(v), 1),
        }
    }
    let (typ, a) = varnum(b);
    let (len, c) = varnum(&b[a..]);
    (typ, a + c, len as usize)
}

/// Zeroes the values a signed Interest's random nonces decide: Nonce (0x0A), SignatureNonce
/// (0x26), the signature (0x2E) and the ParametersSha256Digest component (0x02).
fn mask_interest(wire: &mut [u8]) {
    fn walk(b: &mut [u8]) {
        let mut at = 0;
        while at < b.len() {
            let (typ, h, len) = header(&b[at..]);
            let value = &mut b[at + h..at + h + len];
            match typ {
                0x05 | 0x07 | 0x2C => walk(value),
                0x02 | 0x0A | 0x26 | 0x2E => value.fill(0),
                _ => {}
            }
            at += h + len;
        }
    }
    walk(wire);
}

#[tokio::test(flavor = "current_thread")]
async fn c1_signed_data() {
    let (signer, public) = signer();
    let fresh = signer
        .sign(
            DataBuilder::new(name("/ndn-signer/corpus/data"), b"corpus data")
                .freshness(Duration::from_secs(10)),
        )
        .await
        .unwrap();
    let frozen = frozen("data.hex", &fresh);
    assert_eq!(hex(&fresh), hex(&frozen));

    let data = Data::decode(Bytes::from(frozen)).unwrap();
    assert_eq!(*data.name, name("/ndn-signer/corpus/data"));
    assert_eq!(
        Ed25519Verifier.verify_sync(data.signed_region(), data.sig_value(), &public),
        VerifyOutcome::Valid
    );
}

#[tokio::test(flavor = "current_thread")]
async fn c1_signed_interest() {
    let (signer, public) = signer();
    let fresh = signer
        .sign_interest(
            InterestBuilder::new(name("/ndn-signer/corpus/interest"))
                .app_parameters(b"corpus interest".to_vec())
                .lifetime(Duration::from_millis(4000))
                .signature_time(SIGNATURE_TIME_MS),
        )
        .await
        .unwrap();
    let frozen = frozen("interest.hex", &fresh);
    let (mut a, mut b) = (fresh.to_vec(), frozen.clone());
    mask_interest(&mut a);
    mask_interest(&mut b);
    assert_eq!(hex(&a), hex(&b));

    let interest = Interest::decode(Bytes::from(frozen)).unwrap();
    let region = interest.signed_region().unwrap();
    assert_eq!(
        Ed25519Verifier.verify_sync(&region, interest.sig_value().unwrap(), &public),
        VerifyOutcome::Valid
    );
}

#[test]
fn c1_reason_wire() {
    let classes = [
        NextStep::None,
        NextStep::RetryLater,
        NextStep::FixRequest,
        NextStep::FixLocal,
        NextStep::AskOwner,
        NextStep::AskInviter,
        NextStep::UseOtherDevice,
        NextStep::Enroll,
        NextStep::ProvideSecret,
        NextStep::Upgrade,
    ];
    let fresh: Vec<u8> = classes
        .iter()
        .flat_map(|c| Reason::new(*c, 0).to_wire().to_be_bytes())
        .collect();
    let frozen = frozen("reasons.hex", &fresh);
    assert_eq!(hex(&fresh), hex(&frozen));
    for (pair, class) in frozen.chunks(2).zip(classes) {
        let reason = Reason::from_wire(u16::from_be_bytes([pair[0], pair[1]]));
        assert_eq!((reason.next(), reason.n()), (class, 0));
    }
}

/// c2: `ticket_input` (L9) for a fixed reservation, byte for byte.
#[test]
fn c2_ticket_input() {
    use ndn_signer::{Claim, Reservation, StreamKey, ticket_input};
    let r = Reservation {
        claim: Claim {
            stream: StreamKey {
                key_digest: [0x11; 32],
                pid: name("/ndn-signer/corpus/pid"),
                lane: 3,
            },
            epoch: 2,
            instance: [0x22; 16],
        },
        first: 65,
        n: 64,
        wprev: None,
        not_after_ms: SIGNATURE_TIME_MS + 60_000,
    };
    let fresh = ticket_input(&r);
    assert_eq!(hex(&fresh), hex(&frozen("ticket.hex", &fresh)));
}

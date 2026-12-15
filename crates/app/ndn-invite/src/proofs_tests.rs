//! The secret and its proofs (`proofs.rs`): commitment, proof key, ask and
//! answer proofs, and the derivations ndn-pair-code holds (hint token, keyed
//! fingerprint). The labels are wire: a test recomputes each with the audited
//! crates and the label spelled out.

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use ndn_foundation_types::Name;
use sha2::{Digest, Sha256};

use ndn_pair_code::{SECRET_LEN, SHORT_FINGERPRINT_LEN, hint_token, keyed_fingerprint};

use crate::proofs::{ask_proof, ask_proves, commitment, proof_key};
use crate::wire::{NONCE_LEN, OFFER_ID_LEN, offer_name};

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

fn offer() -> Name {
    offer_name(&n("/alice/laptop"), &[7; OFFER_ID_LEN])
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap();
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// The labels, and what each derivation is, spelled out once: a change to a
/// label or to the construction is a change of the wire, and fails here.
#[test]
fn the_derivations_are_the_documented_ones() {
    let secret = [0x42; SECRET_LEN];
    let anchor = [0x77; 32];
    let offer = offer();

    let mut h = Sha256::new();
    h.update(b"ndn-invite/intro/commit/1");
    h.update(secret);
    assert_eq!(commitment(&secret), <[u8; 32]>::from(h.finalize()));

    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(None, &secret)
        .expand_multi_info(
            &[b"ndn-invite/intro/proof/1", &offer.encode_to_tlv()],
            &mut key,
        )
        .unwrap();
    assert_eq!(proof_key(&secret, &offer), key);

    let (asker, digest, nonce) = (n("/bob/phone/KEY/k1"), [5; 32], [6; NONCE_LEN]);
    assert_eq!(
        ask_proof(&key, &offer, &asker, &digest, &nonce),
        hmac(
            &key,
            &[
                b"ndn-invite/intro/ask/1",
                &offer.encode_to_tlv(),
                &asker.encode_to_tlv(),
                &digest,
                &nonce
            ]
        )
    );

    assert_eq!(
        hint_token(&secret)[..],
        hmac(&secret, &[b"ndn-invite/intro/hint/1"])[..16]
    );
    assert_eq!(
        keyed_fingerprint(&secret, &anchor)[..],
        hmac(&secret, &[b"ndn-invite/intro/fp/1", &anchor])[..SHORT_FINGERPRINT_LEN]
    );
}

/// The ask's proof binds the offer, the asker key, its digest and the nonce:
/// changing any one fails it, as does another secret.
#[test]
fn an_ask_proof_binds_offer_key_digest_and_nonce() {
    let secret = [0x11; SECRET_LEN];
    let key = proof_key(&secret, &offer());
    let (bob, digest, nonce) = (n("/bob/phone/KEY/k1"), [5; 32], [6; NONCE_LEN]);
    let p = ask_proof(&key, &offer(), &bob, &digest, &nonce);
    assert!(ask_proves(&key, &offer(), &bob, &digest, &nonce, &p));
    let other_offer = offer_name(&n("/alice/laptop"), &[8; OFFER_ID_LEN]);
    assert!(!ask_proves(&key, &other_offer, &bob, &digest, &nonce, &p));
    assert!(!ask_proves(
        &key,
        &offer(),
        &n("/carol/phone/KEY/k1"),
        &digest,
        &nonce,
        &p
    ));
    assert!(!ask_proves(&key, &offer(), &bob, &[6; 32], &nonce, &p));
    assert!(!ask_proves(
        &key,
        &offer(),
        &bob,
        &digest,
        &[7; NONCE_LEN],
        &p
    ));
    let guessed = proof_key(&[0x12; SECRET_LEN], &offer());
    assert!(!ask_proves(&guessed, &offer(), &bob, &digest, &nonce, &p));
    assert_ne!(commitment(&secret), commitment(&[0x12; SECRET_LEN]));
}

/// The proof key depends on the offer's name: the same secret under another
/// offer opens nothing of the first.
#[test]
fn the_proof_key_is_bound_to_the_offer_name() {
    let secret = [0x31; SECRET_LEN];
    let other = offer_name(&n("/alice/laptop"), &[9; OFFER_ID_LEN]);
    assert_ne!(proof_key(&secret, &offer()), proof_key(&secret, &other));
}

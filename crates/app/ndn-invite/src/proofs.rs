//! The secret and its proofs (spec §19.1, §19.7): the commitment an offer carries
//! to its secret, the proof key, an ask's and an answer's HMAC. The hint token and
//! the keyed fingerprint of a short code live in `ndn-pair-code`. Audited crates
//! only (`sha2`, `hkdf`, `hmac`, `subtle` through `verify`); each derivation is
//! opened by a label that is part of the wire.

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use ndn_foundation_types::Name;
use sha2::{Digest, Sha256};

use ndn_pair_code::SECRET_LEN;

use crate::wire::{AnswerBody, NONCE_LEN};

/// Domain labels of the exchange's derivations.
const COMMIT: &[u8] = b"ndn-invite/intro/commit/1";
const PROOF_KEY: &[u8] = b"ndn-invite/intro/proof/1";
const ASK_PROOF: &[u8] = b"ndn-invite/intro/ask/1";
const ANSWER_PROOF: &[u8] = b"ndn-invite/intro/answer/1";

type HmacSha256 = Hmac<Sha256>;

/// The commitment an offer carries to its secret: SHA-256 over the label
/// `ndn-invite/intro/commit/1` and the secret.
pub fn commitment(secret: &[u8; SECRET_LEN]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(COMMIT);
    h.update(secret);
    h.finalize().into()
}

/// The offer's proof key: HKDF-SHA256 with the secret as input keying material,
/// no salt, and as info the label `ndn-invite/intro/proof/1` and the offer's Name
/// TLV.
pub fn proof_key(secret: &[u8; SECRET_LEN], offer: &Name) -> [u8; 32] {
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(None, secret)
        .expand_multi_info(&[PROOF_KEY, &offer.encode_to_tlv()], &mut key)
        .expect("32 octets is a valid HKDF-SHA256 output length");
    key
}

fn mac(key: &[u8], label: &[u8], parts: &[&[u8]]) -> HmacSha256 {
    let mut m = HmacSha256::new_from_slice(key).expect("HMAC accepts a key of any length");
    m.update(label);
    for p in parts {
        m.update(p);
    }
    m
}

/// An ask's proof: HMAC-SHA256 under the proof key over the label
/// `ndn-invite/intro/ask/1`, the offer's and the asker key's Name TLVs, the key's
/// public key digest and the ask's nonce.
pub fn ask_proof(
    key: &[u8; 32],
    offer: &Name,
    asker: &Name,
    digest: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
) -> [u8; 32] {
    let tlvs = (offer.encode_to_tlv(), asker.encode_to_tlv());
    mac(key, ASK_PROOF, &[&tlvs.0, &tlvs.1, digest, nonce])
        .finalize()
        .into_bytes()
        .into()
}

/// Whether `proof` is the ask's proof ([`ask_proof`]), compared in constant time.
pub fn ask_proves(
    key: &[u8; 32],
    offer: &Name,
    asker: &Name,
    digest: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    proof: &[u8; 32],
) -> bool {
    let tlvs = (offer.encode_to_tlv(), asker.encode_to_tlv());
    mac(key, ASK_PROOF, &[&tlvs.0, &tlvs.1, digest, nonce])
        .verify_slice(proof)
        .is_ok()
}

/// An answer's proof: HMAC-SHA256 under the proof key over the label
/// `ndn-invite/intro/answer/1` and [`AnswerBody::proven`].
pub fn answer_proof(key: &[u8; 32], answer: &AnswerBody) -> [u8; 32] {
    mac(key, ANSWER_PROOF, &[&answer.proven()])
        .finalize()
        .into_bytes()
        .into()
}

/// Whether `answer` carries its proof under `key`, compared in constant time.
pub fn answer_proves(key: &[u8; 32], answer: &AnswerBody) -> bool {
    answer.proof.is_some_and(|p| {
        mac(key, ANSWER_PROOF, &[&answer.proven()])
            .verify_slice(&p)
            .is_ok()
    })
}

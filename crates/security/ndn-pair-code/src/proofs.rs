//! What a code proves without its offer (spec §19.2, §19.7): the token a short
//! code's hint record is named by and the keyed fingerprint of the anchor. The
//! offer's own proofs (commitment, proof key, ask and answer) stay in ndn-invite.
//! Audited crates only (`sha2`, `hmac`, `subtle` through `verify`); each derivation
//! is opened by a label that is part of the wire.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::names::HINT_TOKEN_LEN;
use crate::short::SHORT_FINGERPRINT_LEN;

/// Octets of an offer's secret ([`ndn_trust_envelope::INTRO_SECRET_LEN`]).
pub const SECRET_LEN: usize = ndn_trust_envelope::INTRO_SECRET_LEN;

/// The label a hint token is derived under.
const HINT_LABEL: &[u8] = b"ndn-invite/intro/hint/1";
/// The label of a short code's keyed fingerprint.
const FINGERPRINT_LABEL: &[u8] = b"ndn-invite/intro/fp/1";

type HmacSha256 = Hmac<Sha256>;

/// The token a short code's hint record is named by: the first 16 octets of
/// `HMAC-SHA256(key = secret, "ndn-invite/intro/hint/1")`. Unguessable without
/// the secret (128 bits), and reveals nothing of it: the secret is never in a
/// name.
pub fn hint_token(secret: &[u8; SECRET_LEN]) -> [u8; HINT_TOKEN_LEN] {
    let mut m = HmacSha256::new_from_slice(secret).expect("HMAC accepts a key of any length");
    m.update(HINT_LABEL);
    let tag = m.finalize().into_bytes();
    let mut token = [0u8; HINT_TOKEN_LEN];
    token.copy_from_slice(&tag[..HINT_TOKEN_LEN]);
    token
}

/// The HMAC a short code's fingerprint is the first octets of.
fn fingerprint_mac(secret: &[u8; SECRET_LEN], anchor: &[u8; 32]) -> HmacSha256 {
    let mut m = HmacSha256::new_from_slice(secret).expect("HMAC accepts a key of any length");
    m.update(FINGERPRINT_LABEL);
    m.update(anchor);
    m
}

/// The fingerprint a named namespace's short code carries: the first
/// [`SHORT_FINGERPRINT_LEN`] octets of `HMAC-SHA256(key = secret,
/// "ndn-invite/intro/fp/1" ‖ anchor)`, `anchor` being the whole 32-octet
/// fingerprint of the namespace's anchor. Keyed by the code's own secret, so a
/// search for an anchor that collides with it can begin only once that code is
/// known, and serves that one code (spec §19.7); not the anchor's own octets,
/// which are public and the same for every code of the namespace.
pub fn keyed_fingerprint(
    secret: &[u8; SECRET_LEN],
    anchor: &[u8; 32],
) -> [u8; SHORT_FINGERPRINT_LEN] {
    let tag = fingerprint_mac(secret, anchor).finalize().into_bytes();
    let mut out = [0u8; SHORT_FINGERPRINT_LEN];
    out.copy_from_slice(&tag[..SHORT_FINGERPRINT_LEN]);
    out
}

/// Whether `tag` is the keyed fingerprint ([`keyed_fingerprint`]) of `anchor`
/// under `secret`, compared in constant time; a tag of any length but
/// [`SHORT_FINGERPRINT_LEN`] is not.
pub fn keyed_fingerprint_matches(secret: &[u8; SECRET_LEN], anchor: &[u8; 32], tag: &[u8]) -> bool {
    tag.len() == SHORT_FINGERPRINT_LEN
        && fingerprint_mac(secret, anchor)
            .verify_truncated_left(tag)
            .is_ok()
}

//! The pairing code: enrolling one's own new device by a line read off a device that runs the
//! namespace's CA (SHAPES-R2R3 §2; `docs/specs/invite.md` §6.3).
//!
//! A pairing code **is** ndn-invite's [`ShortCode`], unchanged on the wire, with the CA prefix
//! `/<ns>/CA` in its device slot:
//!
//! ```text
//! pair-code = ca-prefix SP contact SP word{20}   ; named namespace: 10 octets of keyed fingerprint
//!           | ca-prefix SP contact SP word{36}   ; self-certifying (161=* in ca-prefix): all 32
//! ```
//!
//! Its words carry the payload `S ‖ fingerprint` ([`payload`], [`split_payload`]): a 16-octet
//! secret `S` and the anchor's fingerprint as the code carries it ([`code_fingerprint`], the keyed
//! fingerprint ndn-invite makes, label `ndn-invite/intro/fp/1`). From `S`, under labels of their own
//! so a pairing secret and an introduction secret never collide:
//!
//! - the **hint token** `T` ([`hint_token`]) names the CA's signed record
//!   `/<ns>/CA/32=hint/<T>` ([`hint_record_name`], ndn-invite's `hint_name`): a
//!   [`wire::PairHint`], or once the code is spent a [`wire::PairGone`];
//! - the **enrolment token** `K` ([`enrolment_token`]) is an ordinary invite token
//!   `<role>-<32 hex>-until<U>` (ndncert-extensions §5.1), redeemed once in NDNCERT's encrypted
//!   CHALLENGE and never on any other wire.
//!
//! The CA keeps `T`, the hash of `K`, the role, the mode and `U`, and forgets `S`. A code lives
//! [`DEFAULT_TTL`] unless its maker chooses otherwise within [`TTL_MIN`]..=[`TTL_MAX`]; its expiry
//! `U` is signed data (in the record and the token), never a timer.

use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use ndn_invite::wire::HINT_TOKEN_LEN;
use ndn_invite::{Contact, SECRET_LEN, ShortCode};
use ndn_packet::tlv_type::{NAME_COMPONENT, SELF_CERTIFYING};
use ndn_packet::{Name, NameComponent};
use sha2::Sha256;

pub mod ca;
pub mod join;
pub mod wire;

#[cfg(test)]
mod join_tests;
#[cfg(test)]
mod tests;

use wire::PairRole;

/// The label the hint token `T` is derived under.
pub const HINT_LABEL: &[u8] = b"ndn-namespace/pair/hint/1";
/// The label the enrolment token `K`'s secret is derived under.
pub const TOKEN_LABEL: &[u8] = b"ndn-namespace/pair/token/1";

/// How long a code lives unless its maker says otherwise (SHAPES-R2R3 §7 Q2).
pub const DEFAULT_TTL: Duration = Duration::from_secs(5 * 60);
/// The shortest life a code may be given.
pub const TTL_MIN: Duration = Duration::from_secs(60);
/// The longest life a code may be given.
pub const TTL_MAX: Duration = Duration::from_secs(60 * 60);

/// The last component of a CA prefix: what tells a pairing code from an introduction code, whose
/// device slot names a device (`/<ns>/<role>/<device>`, never ending in `CA`).
const CA: &[u8] = b"CA";

/// `HMAC-SHA256(key = secret, label)`.
fn derive(secret: &[u8; SECRET_LEN], label: &[u8]) -> [u8; 32] {
    let mut m = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts a key of any length");
    m.update(label);
    m.finalize().into_bytes().into()
}

/// The hint token `T`: the first 16 octets of `HMAC-SHA256(S, "ndn-namespace/pair/hint/1")`.
/// It names the CA's record and reveals nothing of `S`.
pub fn hint_token(secret: &[u8; SECRET_LEN]) -> [u8; HINT_TOKEN_LEN] {
    let mut token = [0u8; HINT_TOKEN_LEN];
    token.copy_from_slice(&derive(secret, HINT_LABEL)[..HINT_TOKEN_LEN]);
    token
}

/// The name of the CA's record for a code: `<ca_prefix>/32=hint/<T>`.
pub fn hint_record_name(ca_prefix: &Name, secret: &[u8; SECRET_LEN]) -> Name {
    ndn_invite::hint_name(ca_prefix, &hint_token(secret))
}

/// The enrolment token `K = <role> "-" hex(HMAC-SHA256(S, "ndn-namespace/pair/token/1")[..16])
/// "-until" U`, `U` the code's expiry in Unix seconds: an ordinary invite token, scoped by its
/// role and expiring at `U` (ndncert-extensions §5.1).
pub fn enrolment_token(secret: &[u8; SECRET_LEN], role: PairRole, until: u64) -> String {
    use std::fmt::Write as _;
    let tag = derive(secret, TOKEN_LABEL);
    let mut token = String::with_capacity(6 + 1 + 32 + 6 + 20);
    token.push_str(role.role().as_str());
    token.push('-');
    for b in &tag[..16] {
        let _ = write!(token, "{b:02x}");
    }
    let _ = write!(token, "-until{until}");
    token
}

/// The namespace `/<ns>` a pairing code's device slot `/<ns>/CA` names; `None` for any other name
/// (an introduction code's device, or `/CA` alone).
pub fn pairing_namespace(device: &Name) -> Option<Name> {
    let (last, ns) = device.components().split_last()?;
    (!ns.is_empty() && last.typ == NAME_COMPONENT && last.value.as_ref() == CA)
        .then(|| Name::from_components(ns.iter().cloned()))
}

/// Whether `prefix` is under the self-certifying namespace whose anchor's fingerprint is `anchor`.
fn self_certifying(prefix: &Name, anchor: &[u8; 32]) -> bool {
    prefix
        .components()
        .iter()
        .any(|c: &NameComponent| c.typ == SELF_CERTIFYING && c.value.as_ref() == anchor)
}

/// The anchor's fingerprint as a code for `ca_prefix` carries it: all 32 octets when the namespace
/// is the self-certifying one `anchor` names (the code then has 36 words and writes `161=*`), else
/// ndn-invite's keyed fingerprint of `anchor` under `secret` (10 octets, 20 words).
pub fn code_fingerprint(ca_prefix: &Name, secret: &[u8; SECRET_LEN], anchor: &[u8; 32]) -> Vec<u8> {
    if self_certifying(ca_prefix, anchor) {
        anchor.to_vec()
    } else {
        ndn_invite::proofs::keyed_fingerprint(secret, anchor).to_vec()
    }
}

/// The code for `ca_prefix` (`/<ns>/CA`) with first contact `contact`, secret `secret` and the
/// anchor whose fingerprint is `anchor`. [`ShortCode::encode`] writes it.
pub fn pairing_code(
    ca_prefix: Name,
    contact: Contact,
    secret: [u8; SECRET_LEN],
    anchor: &[u8; 32],
) -> ShortCode {
    let fingerprint = code_fingerprint(&ca_prefix, &secret, anchor);
    ShortCode {
        device: ca_prefix,
        contact: Some(contact),
        secret,
        fingerprint,
    }
}

/// The payload a code's words carry: `S ‖ fingerprint`.
pub fn payload(secret: &[u8; SECRET_LEN], fingerprint: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SECRET_LEN + fingerprint.len());
    out.extend_from_slice(secret);
    out.extend_from_slice(fingerprint);
    out
}

/// A payload's secret and fingerprint; `None` unless the fingerprint is 10 or 32 octets.
pub fn split_payload(payload: &[u8]) -> Option<([u8; SECRET_LEN], &[u8])> {
    let (secret, fingerprint) = payload.split_at_checked(SECRET_LEN)?;
    matches!(
        fingerprint.len(),
        ndn_invite::SHORT_FINGERPRINT_LEN | ndn_trust_envelope::ANCHOR_FINGERPRINT_LEN
    )
    .then(|| (secret.try_into().expect("16 octets"), fingerprint))
}

//! Pairing codes with no data layer (`docs/specs/invite.md` §6, §19.2): what a
//! device needs to read or write a short code and reach the device that gave it,
//! and nothing of the spaces an introduction admits to.
//!
//! - the **short code** ([`ShortCode`]): a line of 20 or 36 words after the
//!   inviter's device name and a first contact ([`Contact`]);
//! - the **proofs** a code carries without its offer: the [`hint_token`] its hint
//!   record is named by and the [`keyed_fingerprint`] of the anchor;
//! - the **names**: a hint record's ([`hint_name`], [`parse_hint_name`]) and the
//!   prefixes a stranger's link carries ([`introduction_prefixes`]);
//! - the inviter's **link hint** ([`LinkHint`]): its key and where to try it.
//!
//! Beside it, the code of a server that waits to become a Hub ([`HubCode`]), which the person's
//! device dials, and what each side proves by it ([`HubProof`]).
//!
//! ndn-invite (the offer, the ask and the answer) and ndn-namespace (pairing)
//! build on it; ndn-link dials by it. The labels `ndn-invite/intro/hint/1` and
//! `ndn-invite/intro/fp/1`, the keywords `32=hint` and `32=intro` and the TLV
//! numbers keep the values ndn-invite gave them: the bytes are the same.

#![deny(missing_docs)]

mod hub;
mod link_hint;
mod names;
mod proofs;
mod short;

#[cfg(test)]
mod hub_tests;
#[cfg(test)]
mod link_hint_tests;
#[cfg(test)]
mod proofs_tests;
#[cfg(test)]
mod short_tests;

pub use crate::hub::{HubCode, HubCodeError, HubContact, HubProof, HubSecret, HubSide};
pub use crate::link_hint::{
    HintCandidate, HintKind, LINK_HINT_CANDIDATES_MAX, LinkHint, read_candidate, tlv,
    write_link_hint,
};
pub use crate::names::{
    HINT_TOKEN_LEN, hint_name, hint_prefix, intro_prefix, introduction_prefixes, parse_hint_name,
};
pub use crate::proofs::{SECRET_LEN, hint_token, keyed_fingerprint, keyed_fingerprint_matches};
pub use crate::short::{Contact, SHORT_FINGERPRINT_LEN, ShortCode, ShortError};

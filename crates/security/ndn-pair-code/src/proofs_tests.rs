//! What a code proves without its offer (`proofs.rs`): the keyed fingerprint.
//! The labels are wire; ndn-invite's `the_derivations_are_the_documented_ones`
//! recomputes them with the label spelled out.

use crate::proofs::{SECRET_LEN, keyed_fingerprint, keyed_fingerprint_matches};
use crate::short::SHORT_FINGERPRINT_LEN;

/// The keyed fingerprint a named namespace's short code carries: ten octets
/// that depend on the code's secret and on the whole anchor fingerprint, and
/// are not the anchor's own octets; a verifier compares it in constant time and
/// refuses a tag of another length.
#[test]
fn the_keyed_fingerprint_depends_on_the_secret_and_the_whole_anchor() {
    let secret: [u8; SECRET_LEN] = core::array::from_fn(|i| (i * 17 + 3) as u8);
    let anchor: [u8; 32] = core::array::from_fn(|i| (i * 7 + 1) as u8);
    let tag = keyed_fingerprint(&secret, &anchor);
    assert_eq!(tag.len(), SHORT_FINGERPRINT_LEN);
    assert_eq!(tag, keyed_fingerprint(&secret, &anchor), "deterministic");
    assert_ne!(
        tag[..],
        anchor[..SHORT_FINGERPRINT_LEN],
        "not the plain truncation"
    );
    let mut other_secret = secret;
    other_secret[15] ^= 1;
    assert_ne!(tag, keyed_fingerprint(&other_secret, &anchor));
    // An anchor that differs only past the first ten octets gives another tag:
    // the whole fingerprint is bound, not a prefix of it.
    let mut other_anchor = anchor;
    other_anchor[31] ^= 1;
    assert_ne!(tag, keyed_fingerprint(&secret, &other_anchor));

    assert!(keyed_fingerprint_matches(&secret, &anchor, &tag));
    assert!(!keyed_fingerprint_matches(&other_secret, &anchor, &tag));
    assert!(!keyed_fingerprint_matches(&secret, &other_anchor, &tag));
    assert!(
        !keyed_fingerprint_matches(&secret, &anchor, &anchor[..SHORT_FINGERPRINT_LEN]),
        "the plain truncation of the anchor is no tag"
    );
    assert!(
        !keyed_fingerprint_matches(&secret, &anchor, &tag[..9]),
        "short"
    );
    let mut long = tag.to_vec();
    long.push(0);
    assert!(!keyed_fingerprint_matches(&secret, &anchor, &long), "long");
    assert!(!keyed_fingerprint_matches(&secret, &anchor, &[]), "empty");
}

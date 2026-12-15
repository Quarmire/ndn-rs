//! The inviter's link hint (`link_hint.rs`): its kinds, its bytes, and which
//! candidates a reader keeps.

use std::net::SocketAddr;

use ndn_tlv::{TlvReader, TlvWriter};

use crate::link_hint::{HintCandidate, HintKind, LINK_HINT_CANDIDATES_MAX, LinkHint, tlv};

fn host(i: u8) -> HintCandidate {
    HintCandidate {
        kind: HintKind::Host,
        addr: SocketAddr::from(([192, 168, 1, i], 7000 + u16::from(i))),
    }
}

fn host6(i: u16) -> HintCandidate {
    HintCandidate {
        kind: HintKind::Advertised,
        addr: SocketAddr::from((
            [0x2001, 0xdb8, 0x1234, 0x5678, 0xaaaa, 0xbbbb, 0xcccc, i],
            9000 + i,
        )),
    }
}

#[test]
fn a_hint_kind_is_a_code_and_back() {
    for kind in [
        HintKind::Host,
        HintKind::Reflexive,
        HintKind::Advertised,
        HintKind::Mapped,
    ] {
        assert_eq!(HintKind::from_code(kind.code()), Some(kind));
    }
    assert_eq!(HintKind::from_code(4), None);
}

/// A hint round-trips; what a reader does not know — an even type, a candidate
/// kind of a later version — is passed over, and what makes no sense — an odd
/// type, two keys, a candidate of the wrong size, no key — is refused.
#[test]
fn a_link_hint_round_trips_and_malformed_ones_are_refused() {
    let hint = LinkHint {
        key: [0x42; 32],
        candidates: vec![host(2), host6(1), host(3)],
    };
    assert_eq!(LinkHint::decode(&hint.encode(), false).unwrap(), hint);

    let mut w = TlvWriter::new();
    w.write_tlv(tlv::LINK_KEY, &[1; 32]);
    w.write_tlv(0x05BE, b"a later even field");
    w.write_tlv(tlv::LINK_CANDIDATE, &[9, 10, 0, 0, 1, 0x1B, 0x58]);
    w.write_tlv(tlv::LINK_CANDIDATE, &[0, 10, 0, 0, 2, 0x1B, 0x58]);
    let got = LinkHint::decode(&w.finish(), false).unwrap();
    assert_eq!(got.candidates.len(), 1, "an unknown kind is passed over");

    let refused = |build: &dyn Fn(&mut TlvWriter)| {
        let mut w = TlvWriter::new();
        build(&mut w);
        LinkHint::decode(&w.finish(), false).unwrap_err()
    };
    refused(&|w| {
        w.write_tlv(tlv::LINK_KEY, &[1; 32]);
        w.write_tlv(tlv::LINK_KEY, &[2; 32]);
    });
    refused(&|w| w.write_tlv(tlv::LINK_CANDIDATE, &[0, 10, 0, 0, 1, 0x1B, 0x58]));
    refused(&|w| {
        w.write_tlv(tlv::LINK_KEY, &[1; 32]);
        w.write_tlv(tlv::LINK_CANDIDATE, &[0, 10, 0, 0, 1, 0x1B]);
    });
    refused(&|w| {
        w.write_tlv(tlv::LINK_KEY, &[1; 31]);
    });
    refused(&|w| {
        w.write_tlv(tlv::LINK_KEY, &[1; 32]);
        w.write_tlv(0x05BF, b"a later critical field");
    });
}

/// A code from a stranger is not made to send datagrams to addresses nobody is
/// at, and a hint's candidates are bounded and distinct.
#[test]
fn a_link_hint_keeps_only_dialable_distinct_candidates_up_to_its_bound() {
    let unusable = [
        HintCandidate {
            kind: HintKind::Host,
            addr: SocketAddr::from(([0, 0, 0, 0], 7000)),
        },
        HintCandidate {
            kind: HintKind::Host,
            addr: SocketAddr::from(([224, 0, 0, 1], 7000)),
        },
        HintCandidate {
            kind: HintKind::Host,
            addr: SocketAddr::from(([255, 255, 255, 255], 7000)),
        },
        HintCandidate {
            kind: HintKind::Host,
            addr: SocketAddr::from(([10, 0, 0, 1], 0)),
        },
        HintCandidate {
            kind: HintKind::Host,
            addr: SocketAddr::from(([0u16; 8], 7000)),
        },
    ];
    let mut candidates: Vec<HintCandidate> = unusable.to_vec();
    candidates.push(host(1));
    candidates.push(host(1));
    candidates.extend((2..40).map(host));
    let hint = LinkHint {
        key: [3; 32],
        candidates,
    };
    let got = LinkHint::decode(&hint.encode(), false).unwrap();
    assert_eq!(got.candidates.len(), LINK_HINT_CANDIDATES_MAX);
    assert_eq!(got.candidates[0], host(1));
    assert_eq!(got.candidates[1], host(2));
    // The encoding keeps at most the bound whatever the host gave, so a hostile
    // reader gets no more than a conforming one.
    let encoded = hint.encode();
    let mut count = 0;
    let mut r = TlvReader::new(encoded);
    while !r.is_empty() {
        if r.read_tlv().unwrap().0 == tlv::LINK_CANDIDATE {
            count += 1;
        }
    }
    assert!(count <= LINK_HINT_CANDIDATES_MAX);
}

/// A stranger's code does not make this device send datagrams to itself or its
/// link: loopback and link-local addresses are dropped when a hint is read,
/// unless the policy allows them; the inviter's own encoding keeps what its
/// gathering gave.
#[test]
fn a_link_hint_drops_loopback_and_link_local_addresses_unless_the_policy_allows() {
    let at = |ip: std::net::IpAddr| HintCandidate {
        kind: HintKind::Host,
        addr: SocketAddr::new(ip, 7000),
    };
    let local = [
        at("127.0.0.1".parse().unwrap()),
        at("::1".parse().unwrap()),
        at("169.254.7.7".parse().unwrap()),
        at("fe80::1".parse().unwrap()),
        at("::ffff:127.0.0.1".parse().unwrap()),
    ];
    let mut candidates = local.to_vec();
    candidates.push(host(1));
    let hint = LinkHint {
        key: [5; 32],
        candidates,
    };
    let encoded = hint.encode();
    assert_eq!(
        LinkHint::decode(&encoded, false).unwrap().candidates,
        vec![host(1)],
        "only the address that reaches beyond this machine and its link is kept"
    );
    let kept = LinkHint::decode(&encoded, true).unwrap().candidates;
    assert_eq!(kept.len(), local.len() + 1, "{kept:?}");
    assert!(local.iter().all(|c| kept.contains(c)), "{kept:?}");
}

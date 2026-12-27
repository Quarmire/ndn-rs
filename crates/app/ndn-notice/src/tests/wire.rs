//! nw1 (the wire and its bounds) and nw2 (which Names a device may list).

use bytes::Bytes;
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Name, NameComponent, tlv_type};
use ndn_policy::PolicyId;
use ndn_refusal::NextStep;
use ndn_tlv::TlvWriter;

use super::assert_reason;
use crate::wire::*;

const GID: [u8; 16] = [7; 16];

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

/// The full name of a version of `w` under the keyword `word`.
fn full(w: &str, word: &'static str, i: u8) -> Name {
    n(w).append_component(NameComponent::keyword(Bytes::from_static(word.as_bytes())))
        .append([i; 16])
        .append("doc")
        .append_component(NameComponent::new(162, Bytes::copy_from_slice(&[i; 32])))
        .append_implicit_digest([i; 32])
}

fn packet(name: Name, content: &[u8]) -> Bytes {
    DataBuilder::new(name, content).sign_digest_sha256()
}

fn notice(seq: u64, names: Vec<Name>) -> Notice {
    Notice {
        device: n("/bob/phone"),
        gid: GID,
        seq,
        prev: (seq > 1).then_some([9; 32]),
        names,
    }
}

fn wire(x: &Notice) -> Bytes {
    packet(x.name(), &x.content())
}

/// A packet at notice 2's Name whose `NOTICE` holds `fields`.
fn raw(fields: &[(u64, &[u8])]) -> Bytes {
    let mut v = TlvWriter::new();
    for (t, b) in fields {
        v.write_tlv(*t, b);
    }
    let mut w = TlvWriter::new();
    w.write_tlv(NOTICE, &v.finish());
    packet(notice(2, vec![]).name(), &w.finish())
}

/// The TLV-VALUE of `x`.
fn value(x: &Name) -> Bytes {
    let mut r = ndn_tlv::TlvReader::new(x.encode_to_tlv());
    r.read_tlv().unwrap().1
}

#[test]
fn nw1_round_trip() {
    for seq in [1, 2, 300, SEQ_MAX] {
        let x = notice(seq, vec![full("/bob", "obj", 1), full("/bob", "obj", 2)]);
        assert_eq!(Notice::decode(&wire(&x)).unwrap(), x);
        assert_eq!(
            Notice::parse_name(&x.name()).unwrap(),
            (x.device.clone(), GID, seq)
        );
    }
    let most = notice(2, (0..64).map(|i| full("/bob", "obj", i)).collect());
    assert_eq!(Notice::decode(&wire(&most)).unwrap().names.len(), NAMES_MAX);
}

#[test]
fn nw1_the_one_before() {
    let mut x = notice(1, vec![full("/bob", "obj", 1)]);
    x.prev = Some([9; 32]);
    assert_reason(Notice::decode(&wire(&x)), NextStep::FixRequest, 96);
    let mut x = notice(2, vec![full("/bob", "obj", 1)]);
    x.prev = None;
    assert_reason(Notice::decode(&wire(&x)), NextStep::FixRequest, 96);
}

#[test]
fn nw1_bounds_and_order() {
    let a = value(&full("/bob", "obj", 1));
    let prev: &[u8] = &[9; 32];
    let bad = |w: Bytes| assert_reason(Notice::decode(&w), NextStep::FixRequest, 96);
    bad(raw(&[(N_PREV, prev)]));
    bad(wire(&notice(
        2,
        (0..65).map(|i| full("/bob", "obj", i)).collect(),
    )));
    bad(raw(&[(N_PREV, prev), (7, &a), (7, &a)]));
    bad(raw(&[(N_PREV, prev), (N_PREV, prev), (7, &a)]));
    bad(raw(&[(7, &a), (N_PREV, prev)]));
    bad(raw(&[(N_PREV, &prev[..31]), (7, &a)]));
    // Not exactly one NOTICE.
    let c = notice(2, vec![full("/bob", "obj", 1)]).content();
    let name = notice(2, vec![]).name();
    bad(packet(name.clone(), &[&c[..], &c[..]].concat()));
    bad(packet(name.clone(), &[]));
    bad(packet(name.clone(), &a));
    bad(packet(name, &c[..c.len() - 1]));
    let mut after = wire(&notice(2, vec![full("/bob", "obj", 1)])).to_vec();
    after.push(0);
    bad(after.into());
}

#[test]
fn nw1_the_largest_packet() {
    // An even field pads a notice to an exact size.
    let a = value(&full("/bob", "obj", 1));
    let sized = |pad: usize| raw(&[(N_PREV, &[9; 32]), (7, &a), (0x087C, &vec![0; pad])]);
    let pad = 7_000 + NOTICE_MAX - sized(7_000).len();
    assert_eq!(sized(pad).len(), NOTICE_MAX);
    Notice::decode(&sized(pad)).unwrap();
    assert_reason(Notice::decode(&sized(pad + 1)), NextStep::FixRequest, 96);
}

#[test]
fn nw1_unknown_fields() {
    let a = value(&full("/bob", "obj", 1));
    let known = [(N_PREV, &[9u8; 32][..]), (7, &a[..])];
    let plain = Notice::decode(&raw(&known)).unwrap();
    for t in [0x087C, 0x087E] {
        for at in 0..=known.len() {
            let mut fields = known.to_vec();
            fields.insert(at, (t, b"later"));
            assert_eq!(Notice::decode(&raw(&fields)).unwrap(), plain);
        }
    }
    for t in [0x0879, 0x087D, 0x0881] {
        let fields = [known[0], known[1], (t, b"later")];
        assert_reason(Notice::decode(&raw(&fields)), NextStep::Upgrade, 96);
    }
}

#[test]
fn nw1_the_notices_name() {
    let bad = |x: Name| {
        assert_reason(Notice::parse_name(&x), NextStep::FixRequest, 96);
    };
    let at = |d: &str| Notice::prefix_of(&n(d), &GID);
    bad(at("/bob/phone").append_sequence_num(0));
    bad(at("/bob/phone").append_sequence_num(SEQ_MAX + 1));
    bad(at("/bob/phone").append_version(1));
    // A number has one form: the shortest.
    bad(at("/bob/phone").append_component(NameComponent::new(
        tlv_type::SEQUENCE_NUM,
        Bytes::from_static(&[0, 1]),
    )));
    bad(at("/bob/phone"));
    bad(Name::root()
        .append_component(NameComponent::keyword(Bytes::from_static(b"ntc")))
        .append(GID)
        .append_sequence_num(1));
    bad(at("/localhost/phone").append_sequence_num(1));
    bad(at("/localhop/phone").append_sequence_num(1));
    bad(at("/bob/32=obj/phone").append_sequence_num(1));
    bad(n("/bob/phone/32=ntc/short").append_sequence_num(1));

    // A device name is at most 100 octets as a Name TLV: "/bob/" and 91 octets are.
    let long = |k: usize| at(&format!("/bob/{}", "p".repeat(k))).append_sequence_num(1);
    assert_eq!(
        Notice::parse_name(&long(91))
            .unwrap()
            .0
            .encode_to_tlv()
            .len(),
        DEVICE_MAX
    );
    bad(long(92));
}

#[test]
fn nw2_which_names_a_device_may_list() {
    let (alice, bob) = (n("/alice"), n("/bob"));
    let by = |person: &Name, name: Name| {
        let x = notice(2, vec![full("/bob", "obj", 1), name]);
        // The Names are the announcer's to answer for: the shape is right.
        let x = Notice::decode(&wire(&x)).unwrap();
        x.check_names(person, &alice)
    };
    let bare = |x: Name| {
        let c = x.components();
        Name::from_components(c[..c.len() - 1].iter().cloned())
    };
    let own = full("/bob", "obj", 2);
    by(&bob, own.clone()).unwrap();
    for word in ["obj", "pol", "acl", "key"] {
        by(&alice, full("/alice", word, 2)).unwrap();
    }
    // The owner names another person's version (P5).
    by(&alice, own.clone()).unwrap();

    for person in [&alice, &bob] {
        for name in [
            bare(own.clone()),
            bare(own.clone()).append("x"),
            n("/bob/phone/32=ntc/x").append_implicit_digest([1; 32]),
            full("/bob", "cap", 2),
            full("/localhost", "obj", 2),
            full("/localhop/bob", "obj", 2),
            Name::root(),
        ] {
            assert_reason(by(person, name), NextStep::FixRequest, 97);
        }
    }
    for name in [
        full("/alice", "obj", 2),
        full("/bob", "pol", 2),
        full("/bob", "acl", 2),
        full("/bob", "key", 2),
        full("/bob/phone", "obj", 2),
        full("/bobby", "obj", 2),
    ] {
        assert_reason(by(&bob, name), NextStep::FixRequest, 97);
    }
}

#[test]
fn nw2_groups_differ_by_owner_and_policy() {
    let p = |o: &str, pid: &str| PolicyId {
        owner: n(o),
        pid: n(pid),
    };
    let a = group_of(&p("/alice", "/x/doc"));
    assert_eq!(a.len(), 3);
    assert!(a.has_prefix(&n("/alice/32=sync")));
    // Where the owner ends and the policy begins is part of the id.
    let ids = [
        gid_of(&p("/alice", "/x/doc")),
        gid_of(&p("/alice", "/x/other")),
        gid_of(&p("/bob", "/x/doc")),
        gid_of(&p("/alice/x", "/doc")),
    ];
    for (i, x) in ids.iter().enumerate() {
        assert!(!ids[..i].contains(x));
    }
}

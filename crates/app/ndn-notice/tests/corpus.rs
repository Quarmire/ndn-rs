//! c1: the frozen corpus. A notice packet decodes to what it was made from and its Content
//! encodes byte for byte, and a fixed policy's group id is what it always was.

use bytes::Bytes;
use ndn_notice::wire::{Notice, gid_of, group_of};
use ndn_packet::{Data, Name};
use ndn_policy::PolicyId;

fn unhex(s: &str) -> Bytes {
    let s = s.trim();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect::<Vec<u8>>()
        .into()
}

fn policy() -> PolicyId {
    PolicyId {
        owner: "/alice".parse().unwrap(),
        pid: Name::root().append([0x11; 16]).append("photos"),
    }
}

#[test]
fn c1_gid() {
    let gid = unhex(include_str!("corpus/gid.hex"));
    assert_eq!(gid_of(&policy())[..], gid[..]);
    let group = group_of(&policy());
    assert_eq!(group, "/alice/32=sync".parse::<Name>().unwrap().append(gid));
}

#[test]
fn c1_notice() {
    let wire = unhex(include_str!("corpus/notice.hex"));
    let notice = Notice::decode(&wire).unwrap();
    let version = |i: u8| {
        "/bob/32=obj"
            .parse::<Name>()
            .unwrap()
            .append([0x22; 16])
            .append("holiday")
            .append_component(ndn_packet::NameComponent::new(
                ndn_packet::tlv_type::VERSION_DIGEST,
                Bytes::copy_from_slice(&[i; 32]),
            ))
            .append_implicit_digest([i + 1; 32])
    };
    let made = Notice {
        device: "/bob/member/phone".parse().unwrap(),
        gid: gid_of(&policy()),
        seq: 300,
        prev: Some([0x33; 32]),
        names: vec![version(0x44), version(0x46)],
    };
    assert_eq!(notice, made);
    let data = Data::decode(wire).unwrap();
    assert_eq!(*data.name, made.name());
    assert_eq!(*data.content().unwrap(), made.content());
}

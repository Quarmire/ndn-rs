//! c1: the frozen corpus. An `ACL` (its `A_READERS` sealed under a fixed CK), a key packet's
//! Name and `WRAPPED`, and a `HELD` answer decode, open and re-encode byte for byte.

use bytes::Bytes;
use ndn_access::wire::{decode_held, decode_wrapped, encode_held, encode_wrapped};
use ndn_access::{Acl, From, KeyName, ListName, held_answer};
use ndn_object::ObjectRoot;
use ndn_packet::Name;
use ndn_security::{ContentKey, RecipientKey, Sealed};
use ndn_signer::OpenedKey;

fn unhex(s: &str) -> Bytes {
    let s = s.trim();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect::<Vec<u8>>()
        .into()
}

fn list() -> ListName {
    ListName {
        owner: "/alice".parse().unwrap(),
        lid: ObjectRoot([0x11; 16]),
        vd: [0x22; 32],
    }
}

#[test]
fn c1_acl() {
    let wire = unhex(include_str!("corpus/acl.hex"));
    let acl = Acl::decode(&wire).unwrap();
    assert_eq!(acl.encode(), wire);
    let t = RecipientKey::from_bytes([0x33; 32]);
    assert_eq!(acl.tag_key, t.public());
    let ck = OpenedKey::new(ContentKey::from_bytes([0x44; 32]));
    let rl = acl.open(&ck, &list()).unwrap();
    assert_eq!(*rl.t.expose(), [0x33; 32]);
    assert_eq!(rl.own_key, "/alice/32=enc/KEY/%01".parse::<Name>().unwrap());
    assert_eq!(rl.readers.len(), 1);
    assert_eq!(rl.readers[0].person, "/bob".parse::<Name>().unwrap());
    assert_eq!(
        rl.readers[0].key,
        "/bob/32=enc/KEY/%02".parse::<Name>().unwrap()
    );
    assert_eq!(rl.readers[0].from, From::Current);
}

#[test]
fn c1_key_packet() {
    let name_wire = unhex(include_str!("corpus/key-name.hex"));
    let mut r = ndn_tlv::TlvReader::new(name_wire.clone());
    let (_, v) = r.read_tlv().unwrap();
    let name = Name::decode(v).unwrap();
    let k = KeyName::parse(&name).unwrap();
    assert_eq!(k.list, list());
    assert_eq!(k.vd, [0x66; 32]);
    assert_eq!(k.name().encode_to_tlv(), name_wire);
    let t = RecipientKey::from_bytes([0x33; 32]);
    let reader = RecipientKey::from_bytes([0x55; 32]);
    assert_eq!(
        k.tag,
        ndn_security::reader_tag_for(t.expose(), &reader.public()).unwrap()
    );
    let wrapped_wire = unhex(include_str!("corpus/wrapped.hex"));
    let w = decode_wrapped(&wrapped_wire).unwrap();
    assert_eq!(encode_wrapped(&w), wrapped_wire);
    let eph: [u8; 32] = w[..32].try_into().unwrap();
    let ck = reader
        .unwrap_ck(
            &eph,
            &Sealed::from_bytes(&w[32..]).unwrap(),
            &k.prefix().encode_to_tlv(),
        )
        .unwrap();
    assert_eq!(*ck.expose(), [0x44; 32]);
}

#[test]
fn c1_held() {
    let wire = unhex(include_str!("corpus/held.hex"));
    let h = decode_held(&wire).unwrap();
    assert_eq!(encode_held(&h), wire);
    let again = held_answer(&[0x77; 16], 5000, |i| {
        Ok(Bytes::from(vec![
            i as u8 + 1;
            if i == 0 { 4096 } else { 904 }
        ]))
    })
    .unwrap();
    assert_eq!(again, h);
}

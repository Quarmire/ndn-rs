//! aw1 (the wire and its bounds) and aw2 (the Names).

use bytes::Bytes;
use ndn_object::ObjectRoot;
use ndn_packet::tlv_type::VERSION_DIGEST;
use ndn_packet::{Name, NameComponent, tlv_type};
use ndn_policy::PolicyId;
use ndn_refusal::NextStep;
use ndn_security::{ContentKey, RecipientKey};
use ndn_signer::OpenedKey;
use ndn_tlv::TlvWriter;

fn ck() -> OpenedKey {
    OpenedKey::new(ContentKey::generate())
}

use super::assert_reason;
use crate::wire::*;

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

fn entry(p: &str, key: &str, from: From) -> ReaderEntry {
    ReaderEntry {
        person: n(p),
        key: if key.is_empty() { Name::root() } else { n(key) },
        from,
        unknown: Vec::new(),
    }
}

/// A reader list sorted by person Name (NDN canonical order: shorter components first).
fn readers(t: &RecipientKey, mut rs: Vec<ReaderEntry>) -> ReaderList {
    rs.sort_by(|a, b| a.person.cmp(&b.person));
    ReaderList {
        t: t.clone(),
        own_key: n("/alice/32=enc/KEY/o"),
        readers: rs,
    }
}

fn list() -> ListName {
    ListName {
        owner: n("/alice"),
        lid: ObjectRoot([7; 16]),
        vd: [9; 32],
    }
}

fn tlv(t: u64, v: &[u8]) -> Vec<u8> {
    let mut w = TlvWriter::new();
    w.write_tlv(t, v);
    w.finish().to_vec()
}

fn acl_of(fields: &[Vec<u8>]) -> Bytes {
    tlv(ACL, &fields.concat()).into()
}
/// V3: the tag-key secret and the `A_READERS` plaintext stay in zeroizing storage end to end
/// (type-level: the encoded and the opened plaintext are `Zeroizing`, `t` a `RecipientKey`).
#[test]
fn aw1_plaintexts_and_t_are_zeroizing() {
    let t = RecipientKey::generate();
    let rl = readers(&t, vec![entry("/bob", "/bob/32=enc/KEY/b", From::Now)]);
    let _: &RecipientKey = &rl.t;
    let plain: zeroize::Zeroizing<Vec<u8>> = rl.encode().unwrap();
    let k = ck();
    let acl = Acl::seal(&k, &list().prefix(), &rl).unwrap();
    let opened: zeroize::Zeroizing<Vec<u8>> = acl.open_plain(&k, &list()).unwrap();
    assert_eq!(*opened, *plain);
    let back = acl.open(&k, &list()).unwrap();
    assert_eq!(back.t.expose(), t.expose());
}

#[test]
fn aw1_round_trips() {
    let t = RecipientKey::generate();
    let ck = ck();
    let mut rs = readers(
        &t,
        vec![
            entry("/bob", "/bob/32=enc/KEY/1", From::Now),
            entry("/carol", "", From::Current),
            entry("/dave", "/dave/32=enc/KEY/2", From::History),
        ],
    );
    rs.readers[0]
        .unknown
        .push((0x08A2, Bytes::from_static(b"kept")));
    let a = Acl::seal(&ck, &list().prefix(), &rs).unwrap();
    assert_eq!(a.tag_key, t.public());
    let wire = a.encode();
    let back = Acl::decode(&wire).unwrap();
    assert_eq!(back, a);
    assert_eq!(back.encode(), wire);
    let opened = back.open(&ck, &list()).unwrap();
    assert_eq!(opened, rs);
    assert_eq!(opened.encode().unwrap(), rs.encode().unwrap());

    let w = [5u8; WRAPPED_LEN];
    assert_eq!(decode_wrapped(&encode_wrapped(&w)).unwrap(), w);
    let h = [6u8; 32];
    assert_eq!(decode_held(&encode_held(&h)).unwrap(), h);
}

#[test]
fn aw1_unknown_fields() {
    let t = RecipientKey::generate();
    let ck = ck();
    let a = Acl::seal(&ck, &list().prefix(), &readers(&t, vec![])).unwrap();
    let even = tlv(0x08A4, b"x");
    let kept = acl_of(&[
        tlv(A_TAG_KEY, &a.tag_key),
        even.clone(),
        tlv(A_READERS, &a.readers),
        tlv(0x08AE, b"y"),
    ]);
    let d = Acl::decode(&kept).unwrap();
    assert_eq!(d.unknown.len(), 2);
    assert_eq!(d.encode(), kept);
    let odd = acl_of(&[
        tlv(A_TAG_KEY, &a.tag_key),
        tlv(A_READERS, &a.readers),
        tlv(0x08B1, b"z"),
    ]);
    assert_reason(Acl::decode(&odd), NextStep::Upgrade, 64);
}

#[test]
fn aw1_bounds_and_order() {
    let t = RecipientKey::generate();
    let ck = ck();
    let a = Acl::seal(&ck, &list().prefix(), &readers(&t, vec![])).unwrap();
    let fr = |b: Bytes| Acl::decode(&b);
    // Order, repeats, absence, trailing bytes.
    assert_reason(
        fr(acl_of(&[
            tlv(A_READERS, &a.readers),
            tlv(A_TAG_KEY, &a.tag_key),
        ])),
        NextStep::FixRequest,
        66,
    );
    assert_reason(
        fr(acl_of(&[
            tlv(A_TAG_KEY, &a.tag_key),
            tlv(A_TAG_KEY, &a.tag_key),
            tlv(A_READERS, &a.readers),
        ])),
        NextStep::FixRequest,
        66,
    );
    assert_reason(
        fr(acl_of(&[tlv(A_TAG_KEY, &a.tag_key)])),
        NextStep::FixRequest,
        66,
    );
    let mut trail = a.encode().to_vec();
    trail.push(0);
    assert_reason(fr(trail.into()), NextStep::FixRequest, 66);
    // A_TAG_KEY ±1, A_READERS short.
    for k in [&a.tag_key[..31], &[a.tag_key.as_slice(), &[1]].concat()[..]] {
        assert_reason(
            fr(acl_of(&[tlv(A_TAG_KEY, k), tlv(A_READERS, &a.readers)])),
            NextStep::FixRequest,
            66,
        );
    }
    assert_reason(
        fr(acl_of(&[
            tlv(A_TAG_KEY, &a.tag_key),
            tlv(A_READERS, &[0; 27]),
        ])),
        NextStep::FixRequest,
        66,
    );
    assert!(
        fr(acl_of(&[
            tlv(A_TAG_KEY, &a.tag_key),
            tlv(A_READERS, &[0; 28])
        ]))
        .is_ok()
    );
    // Low-order and non-canonical tag keys.
    let mut p = [0xffu8; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    let mut high = t.public();
    high[31] |= 0x80;
    let mut one = [0u8; 32];
    one[0] = 1;
    for bad in [[0u8; 32], one, p, high] {
        assert_reason(
            fr(acl_of(&[tlv(A_TAG_KEY, &bad), tlv(A_READERS, &a.readers)])),
            NextStep::FixRequest,
            66,
        );
    }
    // Over 1 MiB.
    let big = vec![0u8; ACL_MAX];
    assert_reason(
        fr(acl_of(&[tlv(A_TAG_KEY, &a.tag_key), tlv(A_READERS, &big)])),
        NextStep::FixRequest,
        66,
    );
    // WRAPPED and HELD ±1, wrong type, trailing.
    for len in [WRAPPED_LEN - 1, WRAPPED_LEN + 1] {
        assert_reason(
            decode_wrapped(&tlv(WRAPPED, &vec![1; len])),
            NextStep::FixRequest,
            66,
        );
    }
    for len in [31, 33] {
        assert_reason(
            decode_held(&tlv(HELD, &vec![1; len])),
            NextStep::FixRequest,
            66,
        );
    }
    assert_reason(
        decode_wrapped(&tlv(HELD, &[1; 92])),
        NextStep::FixRequest,
        66,
    );
    let mut w2 = tlv(WRAPPED, &[1; 92]);
    w2.push(0);
    assert_reason(decode_wrapped(&w2), NextStep::FixRequest, 66);
}

#[test]
fn aw1_readers_rules() {
    let t = RecipientKey::generate();
    let ck = ck();
    let seal_raw = |plain: &[u8]| {
        let a = Acl {
            tag_key: t.public(),
            readers: ck.seal(plain, &list().prefix().encode_to_tlv()),
            unknown: Vec::new(),
        };
        a.open(&ck, &list())
    };
    let ok = readers(&t, vec![entry("/bob", "", From::Now)]);
    assert!(seal_raw(&ok.encode().unwrap()).is_ok());
    let raw = |rs: &[ReaderEntry], secret: &[u8; 32]| {
        let mut w = TlvWriter::new();
        w.write_raw(secret);
        w.write_raw(&n("/alice/32=enc/KEY/o").encode_to_tlv());
        for e in rs {
            let mut v = TlvWriter::new();
            v.write_raw(&e.person.encode_to_tlv());
            v.write_raw(&e.key.encode_to_tlv());
            v.write_tlv(A_FROM, &[e.from as u8]);
            w.write_tlv(A_READER, &v.finish());
        }
        w.finish().to_vec()
    };
    let s = *t.expose();
    let (b, c) = (entry("/bob", "", From::Now), entry("/carol", "", From::Now));
    // Unsorted, duplicate, the owner listed, the wrong t.
    for rs in [
        vec![c.clone(), b.clone()],
        vec![b.clone(), b.clone()],
        vec![entry("/alice", "", From::Now)],
    ] {
        assert_reason(seal_raw(&raw(&rs, &s)), NextStep::FixRequest, 66);
    }
    let other = RecipientKey::generate();
    assert_reason(
        seal_raw(&raw(std::slice::from_ref(&b), other.expose())),
        NextStep::FixRequest,
        66,
    );
    // A_FROM 3, A_FROM of 2 octets.
    let mut v = TlvWriter::new();
    v.write_raw(&b.person.encode_to_tlv());
    v.write_raw(&Name::root().encode_to_tlv());
    v.write_tlv(A_FROM, &[3]);
    let mut w = TlvWriter::new();
    w.write_raw(&s);
    w.write_raw(&Name::root().encode_to_tlv());
    w.write_tlv(A_READER, &v.finish());
    assert_reason(seal_raw(&w.finish()), NextStep::FixRequest, 66);
    // 1,024 readers pass, 1,025 do not.
    let many = |k: usize| {
        let rs: Vec<ReaderEntry> = (0..k)
            .map(|i| entry(&format!("/p{i:05}"), "", From::Now))
            .collect();
        rs
    };
    assert!(seal_raw(&raw(&many(READERS_MAX), &s)).is_ok());
    assert_reason(
        seal_raw(&raw(&many(READERS_MAX + 1), &s)),
        NextStep::FixRequest,
        66,
    );
    assert_reason(
        readers(&t, many(READERS_MAX + 1)).encode(),
        NextStep::FixRequest,
        66,
    );
    // Under another CK or another list's prefix: refused 66.
    let a = Acl::seal(&ck, &list().prefix(), &ok).unwrap();
    let other = OpenedKey::new(ContentKey::generate());
    assert_reason(a.open(&other, &list()), NextStep::FixRequest, 66);
    let mut l2 = list();
    l2.lid = ObjectRoot([8; 16]);
    assert_reason(a.open(&ck, &l2), NextStep::FixRequest, 66);
}

#[test]
fn aw2_names() {
    let p = PolicyId {
        owner: n("/alice"),
        pid: n("/pid"),
    };
    let lid = lid_of(&p);
    assert_ne!(
        lid,
        lid_of(&PolicyId {
            owner: n("/alice"),
            pid: n("/pid2"),
        })
    );
    let l = ListName {
        owner: n("/alice"),
        lid,
        vd: [3; 32],
    };
    let ln = l.name();
    assert_eq!(ListName::parse(&ln).unwrap(), l);
    assert_eq!(
        ln.to_string(),
        ListName::parse(&ln).unwrap().name().to_string()
    );
    // A readable component makes it no list version.
    let with = l
        .prefix()
        .append_component(NameComponent::generic(Bytes::from_static(b"x")))
        .append_component(NameComponent::new(
            VERSION_DIGEST,
            Bytes::from_static(&[3; 32]),
        ));
    assert_reason(ListName::parse(&with), NextStep::FixRequest, 66);

    let k = KeyName {
        list: l.clone(),
        tag: [4; 16],
        vd: [5; 32],
    };
    assert_eq!(KeyName::parse(&k.name()).unwrap(), k);
    assert_eq!(k.prefix(), l.key_prefix(&[4; 16]));
    // 16/32/16 exactly; a fourth readable component → 64.
    let comps = |extra: bool, avd: usize, b: usize| {
        let mut nn = key_list_prefix(&l.owner, &l.lid)
            .append_component(NameComponent::generic(Bytes::from(vec![1u8; avd])))
            .append_component(NameComponent::generic(Bytes::from(vec![2u8; b])));
        if extra {
            nn = nn.append_component(NameComponent::generic(Bytes::from_static(b"4th")));
        }
        nn.append_component(NameComponent::new(
            VERSION_DIGEST,
            Bytes::from_static(&[5; 32]),
        ))
    };
    assert!(KeyName::parse(&comps(false, 32, 16)).is_ok());
    for bad in [
        comps(true, 32, 16),
        comps(false, 31, 16),
        comps(false, 32, 17),
    ] {
        assert_reason(KeyName::parse(&bad), NextStep::FixRequest, 64);
    }
    assert_reason(KeyName::parse(&ln), NextStep::FixRequest, 64);

    // Hold ask and answer Names.
    let v = ndn_object::VersionName::parse(
        n("/bob/32=obj")
            .append_component(NameComponent::generic(Bytes::from_static(&[1; 16])))
            .append_component(NameComponent::new(
                VERSION_DIGEST,
                Bytes::from_static(&[2; 32]),
            )),
    )
    .unwrap();
    let a = AskName {
        holder: n("/carol/laptop"),
        version: v,
        nonce: [9; 16],
    };
    let an = a.name();
    assert_eq!(AskName::parse(&an).unwrap(), a);
    let signed = an.clone().append_component(NameComponent::new(
        tlv_type::PARAMETERS_SHA256,
        Bytes::from_static(&[0; 32]),
    ));
    assert_eq!(AskName::parse(&signed).unwrap(), a);
    let junk = an.append_component(NameComponent::generic(Bytes::from_static(b"x")));
    assert_reason(AskName::parse(&junk), NextStep::FixRequest, 66);
}

#[test]
fn aw1_held_answer_index() {
    let nonce = [1u8; 16];
    let payload = vec![7u8; 4096 * 3 + 5];
    let h1 = held_answer(&nonce, payload.len() as u64, |i| {
        assert!(i < 4);
        let s = (i as usize) * 4096;
        Ok(Bytes::copy_from_slice(
            &payload[s..(s + 4096).min(payload.len())],
        ))
    })
    .unwrap();
    let h2 = held_answer(&[2u8; 16], payload.len() as u64, |i| {
        let s = (i as usize) * 4096;
        Ok(Bytes::copy_from_slice(
            &payload[s..(s + 4096).min(payload.len())],
        ))
    })
    .unwrap();
    assert_ne!(h1, h2);
}

//! w1–w5: the envelope, its digest, keyword and kind, sealed ids, parents.

use bytes::Bytes;
use ndn_packet::encode::DataBuilder;
use ndn_packet::tlv_type::VERSION_DIGEST;
use ndn_packet::{Data, Name, NameComponent};
use ndn_refusal::NextStep;
use ndn_tlv::TlvWriter;
use sha2::{Digest, Sha256};

use super::*;
use crate::wire::{
    ACL, Blob, Body, CAP, Carried, KEY as KW_KEY, OBJ, Object, POL, decode_object, encode_object,
    object_prefix, version_name,
};
use crate::{O_INLINE, O_KIND, O_PARENT, O_POLICY, O_WSEQ, OBJECT};

fn tlv(t: u64, v: &[u8]) -> Vec<u8> {
    let mut w = TlvWriter::new();
    w.write_tlv(t, v);
    w.finish().to_vec()
}

fn name_value(n: &Name) -> Vec<u8> {
    let full = n.encode_to_tlv();
    let mut r = ndn_tlv::TlvReader::new(full);
    r.read_tlv().unwrap().1.to_vec()
}

/// A `pol` version Name of `/alice/laptop`.
fn pol_name() -> Name {
    n(WRITER)
        .append_component(NameComponent::keyword(Bytes::from_static(b"pol")))
        .append_component(NameComponent::generic(Bytes::from(vec![1u8; 16])))
        .append_component(NameComponent::new(
            VERSION_DIGEST,
            Bytes::from(vec![2u8; 32]),
        ))
}

fn obj(fields: &[Vec<u8>]) -> Bytes {
    Bytes::from(tlv(OBJECT, &fields.concat()))
}

fn kind16() -> Vec<u8> {
    tlv(O_KIND, &[16])
}
fn policy() -> Vec<u8> {
    tlv(O_POLICY, &name_value(&pol_name()))
}
/// An `O_WSEQ` of 42 octets: a signer digest no test key has, lane 0, `seq`.
fn wseq(seq: u64) -> Vec<u8> {
    let mut v = vec![0; 34];
    v.extend_from_slice(&seq.to_be_bytes());
    tlv(O_WSEQ, &v)
}
fn inline(len: usize) -> Vec<u8> {
    tlv(O_INLINE, &vec![7u8; len])
}

fn fails(content: Bytes, class: NextStep, k: u8, what: &str) {
    let e = decode_object(&content).unwrap_err();
    assert!(
        is(&e, class, k),
        "{what}: expected {class:?} {k}, got {:?}: {e}",
        reason(&e)
    );
}

/// A signed version of `/alice/laptop` (keyword `kw`, `readable`) whose Content is `content`.
pub(crate) fn signed_version(
    kw: &'static [u8],
    readable: &[u8],
    content: &Bytes,
    signer: &TestSigner,
) -> Bytes {
    let oid = Oid {
        root: ObjectRoot([3u8; 16]),
        readable: if readable.is_empty() {
            vec![]
        } else {
            vec![NameComponent::generic(Bytes::copy_from_slice(readable))]
        },
    };
    let name = version_name(object_prefix(&n(WRITER), kw, &oid), content);
    signer.sign_now(DataBuilder::new(name, content))
}

#[test]
fn w1_object_codec() {
    let pol = pol_name();
    let parent = Name::from_components(pol.components().iter().cloned());
    for value in [
        Carried::Plain(Body::Inline(Bytes::from_static(b"hello"))),
        Carried::Plain(Body::Blob(Blob {
            size: 5000,
            payload: [4; 32],
            root: [5; 32],
        })),
        Carried::Sealed {
            acl: n("/alice/acl"),
            body: Body::Inline(Bytes::from_static(b"ct")),
            path: None,
        },
    ] {
        let o = Object {
            kind: 16,
            parents: vec![parent.clone(), parent.clone()],
            policy: Some(pol.clone()),
            signer: [6; 32],
            lane: 3,
            seq: 9,
            wprev: Some(pol.clone()),
            value,
        };
        assert_eq!(
            decode_object(&encode_object(&o)).unwrap(),
            o,
            "OBJECT round-trips"
        );
    }
    let base = decode_object(&obj(&[kind16(), policy(), wseq(1), inline(3)])).unwrap();
    let with_even = obj(&[
        kind16(),
        tlv(0x0866, b"later"),
        policy(),
        wseq(1),
        inline(3),
        tlv(0x0870, b"x"),
    ]);
    assert_eq!(
        decode_object(&with_even).unwrap(),
        base,
        "unknown even fields are skipped"
    );

    // ... and kept: the stored Data is the admitted one, byte for byte.
    let (_ts, s) = test_store();
    let a = alice(&s);
    let signer = TestSigner::new(7, KEY);
    let wire = signed_version(OBJ, b"even", &with_even, &signer);
    a.admit(wire.clone()).unwrap();
    let name = (*Data::decode(wire.clone()).unwrap().name).clone();
    assert_eq!(
        s.fetch(&name).unwrap(),
        Some(wire),
        "the unknown even field is kept"
    );

    fails(
        obj(&[kind16(), tlv(0x0901, b"x"), policy(), wseq(1), inline(3)]),
        NextStep::Upgrade,
        1,
        "unknown odd",
    );
    fails(
        obj(&[wseq(1), kind16(), policy(), inline(3)]),
        NextStep::FixRequest,
        5,
        "out of order",
    );
    fails(
        obj(&[kind16(), kind16(), policy(), wseq(1), inline(3)]),
        NextStep::FixRequest,
        5,
        "repeated",
    );
    fails(
        obj(&[kind16(), policy(), inline(3)]),
        NextStep::FixRequest,
        5,
        "missing WSEQ",
    );
    let mut trailing = obj(&[kind16(), policy(), wseq(1), inline(3)]).to_vec();
    trailing.extend_from_slice(&tlv(0x0866, b"x"));
    fails(Bytes::from(trailing), NextStep::FixRequest, 5, "trailing");
    let mut stage_2 = vec![0, 0];
    stage_2.extend_from_slice(&1u64.to_be_bytes());
    fails(
        obj(&[kind16(), policy(), tlv(O_WSEQ, &stage_2), inline(3)]),
        NextStep::FixRequest,
        5,
        "a 10-octet (stage-2) O_WSEQ",
    );
    fails(
        obj(&[tlv(O_KIND, &[1]), policy(), wseq(1), inline(3)]),
        NextStep::FixRequest,
        5,
        "a pol version carrying O_POLICY",
    );
    fails(
        obj(&[kind16(), policy(), wseq(1), inline(1025)]),
        NextStep::FixRequest,
        5,
        "inline 1,025",
    );
    let nine: Vec<Vec<u8>> = (0..9).map(|_| tlv(O_PARENT, &name_value(&pol))).collect();
    fails(
        obj(&[vec![kind16()], nine, vec![policy(), wseq(1), inline(3)]].concat()),
        NextStep::FixRequest,
        5,
        "9 parents",
    );
    fails(
        obj(&[kind16(), policy(), wseq(0), inline(3)]),
        NextStep::FixRequest,
        5,
        "seq 0",
    );
}

#[tokio::test]
async fn w2_version_digest_is_checked() {
    let (_ts, s) = test_store();
    let a = alice(&s);
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    for len in [10, 1025] {
        let v = a
            .put(data_draft(&a, &format!("v{len}"), &p, vec![1u8; len]).await)
            .await
            .unwrap();
        let wire = s.fetch(v.name()).unwrap().unwrap();
        let data = Data::decode(wire).unwrap();
        let last = &v.name().components()[v.name().len() - 1];
        assert_eq!(
            (last.typ, last.value.len()),
            (162, 32),
            "vd is component 162 of 32 octets"
        );
        let mut h = Sha256::new();
        h.update(v.object_prefix().encode_to_tlv());
        h.update(data.content().unwrap());
        assert_eq!(
            last.value.as_ref(),
            h.finalize().as_slice(),
            "vd = SHA-256(prefix Name TLV ‖ Content)"
        );
    }
    // A changed Content, and a changed object prefix, under the same vd.
    let (_ts2, s2) = test_store();
    let b = objects(&s2, Arc::new(TestSigner::new(8, "/bob/KEY/k")), [0; 32]).unwrap();
    let v = a
        .put(data_draft(&a, "w", &p, b"value".to_vec()).await)
        .await
        .unwrap();
    let content = Data::decode(s.fetch(v.name()).unwrap().unwrap())
        .unwrap()
        .content()
        .unwrap()
        .clone();
    let mut o = decode_object(&content).unwrap();
    o.value = Carried::Plain(Body::Inline(Bytes::from_static(b"other")));
    let signer = TestSigner::new(7, KEY);
    let changed = signer.sign_now(DataBuilder::new(v.name().clone(), &encode_object(&o)));
    let e = b.admit(changed).unwrap_err();
    assert!(
        is(&e, NextStep::FixRequest, 3),
        "changed Content is BadDigest: {e}"
    );
    let mut comps = v.name().components().to_vec();
    let at = comps.len() - 2;
    comps[at] = NameComponent::generic(Bytes::from_static(b"renamed"));
    let renamed = Name::from_components(comps);
    let moved = signer.sign_now(DataBuilder::new(renamed, &content));
    let e = b.admit(moved).unwrap_err();
    assert!(
        is(&e, NextStep::FixRequest, 3),
        "changed prefix is BadDigest: {e}"
    );
    assert!(s2.held(&n(WRITER)).is_empty(), "nothing stored");
}

#[test]
fn w3_keyword_and_kind_agree() {
    let (_ts, s) = test_store();
    let a = alice(&s);
    let signer = TestSigner::new(7, KEY);
    let kws: [(&'static [u8], u64); 5] = [(OBJ, 16), (POL, 1), (ACL, 2), (KW_KEY, 3), (CAP, 4)];
    for (kw, own) in kws {
        for (_, kind) in kws {
            let pol_field = if kind == 1 { vec![] } else { policy() };
            let content = obj(&[tlv(O_KIND, &[kind as u8]), pol_field, wseq(1), inline(3)]);
            let wire = signed_version(kw, b"k", &content, &signer);
            let got = a.admit(wire);
            let label = String::from_utf8_lossy(kw);
            if kind == own {
                assert!(got.is_ok(), "{label} with kind {kind} is admitted: {got:?}");
            } else {
                let e = got.unwrap_err();
                assert!(
                    is(&e, NextStep::FixRequest, 4),
                    "{label} with kind {kind} is BadKind: {e}"
                );
            }
        }
    }
    for kind in [0u8, 5, 15] {
        let content = obj(&[tlv(O_KIND, &[kind]), policy(), wseq(1), inline(3)]);
        let e = a
            .admit(signed_version(OBJ, b"k", &content, &signer))
            .unwrap_err();
        assert!(
            is(&e, NextStep::Upgrade, 1),
            "kind {kind} is Upgrade 1: {e}"
        );
    }
}

#[tokio::test]
async fn w4_sealed_ids_are_opaque() {
    let (_ts, s) = test_store();
    let a = alice(&s);
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    let sealed = Value::Sealed {
        acl: n("/alice/acl"),
        ct: Bytes::from_static(b"ciphertext"),
    };
    let mut d = data_draft(&a, "readable", &p, vec![]).await;
    d.value = sealed.clone();
    let e = a.put(d).await.unwrap_err();
    assert!(
        is(&e, NextStep::FixRequest, 6),
        "a readable sealed put is FixRequest 6: {e}"
    );

    let o = Object {
        kind: 16,
        parents: vec![],
        policy: Some(p.name().clone()),
        signer: crate::key_digest(&TestSigner::new(7, KEY).public()),
        lane: 0,
        seq: 1,
        wprev: None,
        value: Carried::Sealed {
            acl: n("/alice/acl"),
            body: Body::Inline(Bytes::from_static(b"ct")),
            path: None,
        },
    };
    let wire = signed_version(
        OBJ,
        b"readable",
        &encode_object(&o),
        &TestSigner::new(7, KEY),
    );
    let e = a.admit(wire).unwrap_err();
    assert!(
        is(&e, NextStep::FixRequest, 6),
        "a readable sealed admit is FixRequest 6: {e}"
    );

    // A plain object, continued as sealed: its root is not known as sealed.
    let mut plain = data_draft(&a, "x", &p, b"plain".to_vec()).await;
    plain.oid = Some(Oid {
        root: ObjectRoot([9; 16]),
        readable: vec![],
    });
    let pv = a.put(plain).await.unwrap();
    let mut cont = data_draft(&a, "x", &p, vec![]).await;
    cont.oid = None;
    cont.parents = vec![pv];
    cont.value = sealed.clone();
    let e = a.put(cont).await.unwrap_err();
    assert!(
        is(&e, NextStep::FixRequest, 6),
        "continuing a plain root as sealed is FixRequest 6: {e}"
    );

    // A new sealed object, continued: allowed.
    let mut first = data_draft(&a, "x", &p, vec![]).await;
    first.oid = None;
    first.value = sealed.clone();
    let sv = a.put(first).await.unwrap();
    assert!(sv.readable().is_empty());
    let mut next = data_draft(&a, "x", &p, vec![]).await;
    next.oid = None;
    next.parents = vec![sv.clone()];
    next.value = sealed;
    assert_eq!(
        a.put(next).await.unwrap().root(),
        sv.root(),
        "a sealed continuation keeps the root"
    );
}

/// no4: `O_PATH` stands last and once, beside a sealed value alone, and is kept as it came.
#[tokio::test]
async fn no4_a_sealed_version_s_path() {
    let sealed = |octets: &[u8]| {
        let mut v = tlv(ndn_packet::tlv_type::NAME, &name_value(&n("/alice/acl")));
        v.extend_from_slice(&tlv(O_INLINE, octets));
        tlv(crate::O_SEALED, &v)
    };
    let path = |len: usize| tlv(crate::O_PATH, &vec![5u8; len]);
    let good = [kind16(), policy(), wseq(1), sealed(b"ct"), path(60)];
    let o = decode_object(&obj(&good)).unwrap();
    let Carried::Sealed { path: Some(p), .. } = &o.value else {
        panic!("{o:?}");
    };
    assert_eq!(p[..], [5u8; 60]);
    assert_eq!(encode_object(&o), obj(&good), "last, after O_SEALED");
    assert!(decode_object(&obj(&[good.concat(), tlv(0x0866, b"x")])).is_ok());
    let bad = |fields: &[Vec<u8>], what: &str| {
        fails(obj(fields), NextStep::FixRequest, 5, what);
    };
    let (k, p, w, s) = (kind16(), policy(), wseq(1), sealed(b"ct"));
    bad(
        &[k.clone(), p.clone(), w.clone(), path(60), s.clone()],
        "before O_SEALED",
    );
    bad(&[good.concat(), path(60)], "twice");
    bad(
        &[k.clone(), p.clone(), w.clone(), inline(3), path(60)],
        "plain",
    );
    for len in [0, 28, 59, 61, 92 + 1, 348] {
        bad(
            &[k.clone(), p.clone(), w.clone(), s.clone(), path(len)],
            &format!("{len} octets"),
        );
    }
    let longest = decode_object(&obj(&[
        k.clone(),
        p.clone(),
        w.clone(),
        s.clone(),
        path(316),
    ]));
    assert!(longest.is_ok());

    // Put, stored, read back; admitted elsewhere byte for byte.
    let (_ts, store) = test_store();
    let a = alice(&store);
    let pv = a.put(pol_draft(&a, "p").await).await.unwrap();
    let mut d = data_draft(&a, "x", &pv, vec![]).await;
    d.oid = None;
    d.value = Value::Sealed {
        acl: n("/alice/acl"),
        ct: Bytes::from(vec![1u8; 2_000]),
    };
    d.path = Some(Bytes::from(vec![5u8; 92]));
    let v = a.put(d.clone()).await.unwrap();
    let wire = store.fetch(v.name()).unwrap().unwrap();
    let env = crate::envelope(&wire).unwrap();
    assert_eq!(env.path, d.path);
    assert_eq!(a.value(&v, None).await.unwrap(), d.value);
    let (_ts2, s2) = test_store();
    let b = objects(&s2, Arc::new(TestSigner::new(8, "/bob/KEY/k")), [0; 32]).unwrap();
    b.admit(wire.clone()).unwrap();
    assert_eq!(s2.fetch(v.name()).unwrap(), Some(wire));

    // A plain draft, and a path of another length, are refused before anything is signed.
    let mut plain = data_draft(&a, "y", &pv, vec![1]).await;
    plain.path = d.path.clone();
    let e = a.put(plain).await.unwrap_err();
    assert!(is(&e, NextStep::FixRequest, 5), "a plain draft: {e}");
    let mut odd = d.clone();
    odd.path = Some(Bytes::from_static(b"/notes"));
    let e = a.put(odd).await.unwrap_err();
    assert!(is(&e, NextStep::FixRequest, 5), "not a sealed path: {e}");

    // To a reader that doesn't know the number the field is any later one: skipped where it
    // stands, and the envelope kept.
    let later = obj(&[good[..4].concat(), tlv(0x0874, &[5u8; 60])]);
    let bare = decode_object(&obj(&good[..4])).unwrap();
    assert_eq!(decode_object(&later).unwrap(), bare);
}

/// no4: an envelope that a path makes longer than one packet is refused when it is made.
#[tokio::test]
async fn no4_an_envelope_too_long_with_its_path() {
    let (_ts, store) = test_store();
    let long = n(&format!("/{}", "w".repeat(950)));
    let signer = TestSigner::new(7, "/w/KEY/k1");
    let own = signer.public();
    let ledger = crate::LocalLedger::open(store.clone(), &[own]).unwrap();
    let a = Objects::open(Arc::new(ledger), long, Arc::new(signer), own).unwrap();
    let pv = a.put(pol_draft(&a, "p").await).await.unwrap();
    let sealed = |parents: Vec<VersionName>, len: usize| {
        let (a, pv) = (&a, &pv);
        async move {
            let mut d = data_draft(a, "x", pv, vec![]).await;
            d.oid = None;
            d.parents = parents;
            d.value = Value::Sealed {
                acl: n("/alice/acl"),
                ct: Bytes::from(vec![1u8; len]),
            };
            d
        }
    };
    let first = a.put(sealed(Vec::new(), 1).await).await.unwrap();
    let mut parents = vec![first];
    for i in 0..4 {
        let d = sealed(vec![parents[0].clone()], 2 + i).await;
        parents.push(a.put(d).await.unwrap());
    }
    // Five parents, a policy, a version before it and the Name, of 1,000 octets each.
    let size = |v: &VersionName| store.fetch(v.name()).unwrap().unwrap().len();
    let mut len = 1;
    while size(&a.put(sealed(parents.clone(), len).await).await.unwrap()) < 8_600 {
        len += 50;
    }
    let mut d = sealed(parents, len).await;
    d.path = Some(Bytes::from(vec![5u8; 60]));
    assert!(size(&a.put(d.clone()).await.unwrap()) <= crate::REPLY_MAX);
    d.path = Some(Bytes::from(vec![5u8; 316]));
    // Before a position is reserved: as often as it is asked, the next version is put.
    for _ in 0..6 {
        let e = a.put(d.clone()).await.unwrap_err();
        assert!(is(&e, NextStep::FixRequest, 5), "{e}");
        assert!(e.why.contains("8800"), "{e}");
    }
    let state = a.ledger().state(&d.claim.stream).unwrap();
    assert_eq!(state.next, state.last.wseq + 1);
    d.path = Some(Bytes::from(vec![5u8; 60]));
    a.put(d.clone()).await.unwrap();
    // A new object's reserved root is as good as before.
    let root = a.reserve_sealed_root().unwrap();
    d.oid = Some(Oid {
        root,
        readable: Vec::new(),
    });
    d.parents = Vec::new();
    d.value = Value::Sealed {
        acl: n(&format!("/{}", "l".repeat(6_000))),
        ct: Bytes::from_static(b"ct"),
    };
    d.path = Some(Bytes::from(vec![5u8; 316]));
    let e = a.put(d.clone()).await.unwrap_err();
    assert!(is(&e, NextStep::FixRequest, 5), "{e}");
    d.path = None;
    a.put(d).await.unwrap();
}

/// A version Name of `writer` under keyword `kw` for root `[3; 16]` and `readable`.
fn named(writer: &str, kw: &'static [u8], readable: &[u8]) -> Name {
    let oid = Oid {
        root: ObjectRoot([3u8; 16]),
        readable: vec![NameComponent::generic(Bytes::copy_from_slice(readable))],
    };
    object_prefix(&n(writer), kw, &oid).append_component(NameComponent::new(
        VERSION_DIGEST,
        Bytes::from(vec![8u8; 32]),
    ))
}

/// w5 (§13.3, Names): every parent has the version's keyword and oid, and a `pol` version's
/// parents its writer; else `FixRequest` 5, at admit and at put.
#[tokio::test]
async fn w5_parents_name_the_same_object() {
    let (_ts, s) = test_store();
    let a = alice(&s);
    let signer = TestSigner::new(7, KEY);
    let cases: [(&'static [u8], Name, &str); 4] = [
        (OBJ, named(WRITER, OBJ, b"other"), "another oid"),
        (OBJ, named(WRITER, POL, b"k"), "another keyword"),
        (
            POL,
            named("/bob/phone", POL, b"k"),
            "a pol parent of another writer",
        ),
        (OBJ, named(WRITER, OBJ, b"k"), "the same object"),
    ];
    for (kw, parent, what) in cases {
        let o = Object {
            kind: if kw == POL { 1 } else { 16 },
            parents: vec![parent],
            policy: (kw != POL).then(pol_name),
            signer: [0; 32],
            lane: 0,
            seq: 1,
            wprev: None,
            value: Carried::Plain(Body::Inline(Bytes::from_static(b"v"))),
        };
        let got = a.admit(signed_version(kw, b"k", &encode_object(&o), &signer));
        if what == "the same object" {
            assert!(got.is_ok(), "{what}: {got:?}");
        } else {
            let e = got.unwrap_err();
            assert!(is(&e, NextStep::FixRequest, 5), "{what}: {e}");
        }
    }
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    let mut d = data_draft(&a, "d", &p, vec![1]).await;
    d.parents = vec![p.clone()];
    let e = a.put(d).await.unwrap_err();
    assert!(
        is(&e, NextStep::FixRequest, 5),
        "put: a pol parent of obj: {e}"
    );
    let mut q = pol_draft(&a, "p").await;
    q.policy = Some(p);
    let e = a.put(q).await.unwrap_err();
    assert!(
        is(&e, NextStep::FixRequest, 5),
        "put: a pol draft naming a policy: {e}"
    );
}

//! jp1: which names are a policy's (`docs/specs/policy.md`, `is_of`).

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use bytes::Bytes;
use ndn_object::{PieceKind, VersionName, piece_name, pieces_base};
use ndn_packet::{Name, NameComponent};
use ndn_sync::DataStore as _;
use ndn_tlv::{TlvReader, TlvWriter};
use sha2::{Digest, Sha256};

use super::judge::setup;
use super::n;
use super::world::*;
use crate::PolicyId;
use crate::policy::index;
use crate::records::key;

/// Every piece of the value `payload` (of up to 128 chunks) of `v`'s object.
fn pieces(v: &VersionName, payload: &[u8]) -> Vec<Name> {
    let base = pieces_base(&v.object_prefix(), &Sha256::digest(payload).into());
    let chunks = payload.len().div_ceil(4_096) as u64;
    (0..chunks)
        .map(PieceKind::Chunk)
        .chain([PieceKind::Manifest(0)])
        .map(|k| piece_name(&base, k))
        .collect()
}

fn with_digest(n: &Name) -> Name {
    n.clone().append_implicit_digest([4; 32])
}

#[tokio::test]
async fn jp1_a_name_is_a_policy_s_by_the_index_alone() {
    let s = setup().await;
    let (q, qv) = s
        .owner
        .create(&oid(&n("/o"), "diary"), body(&[&s.pp.bob]))
        .await;
    let p = &s.p;
    let ds = Arc::new(Counting::default());
    let d = Device::on_store(&s.pp, &s.pp.k3, ds.clone()).await;
    // One object of Bob's under both policies: small and large, one large value in both.
    let o = oid(&n("/bob"), "x");
    let (own, other, both) = (vec![1u8; 9_000], vec![2u8; 9_000], vec![3u8; 9_000]);
    let small = s.bob.data(&s.pv, &o, b"small").await;
    let large = s.bob.data(&s.pv, &o, &own).await;
    let shared = s.bob.data(&s.pv, &o, &both).await;
    let foreign = s.bob.data(&qv, &o, &other).await;
    let shared_q = s.bob.data(&qv, &o, &both).await;
    // Stored, and indexed only when the store is opened again.
    let stray = s.bob.data(&s.pv, &o, b"stray").await;
    d.take(&[s.pv_wire(), s.owner.wire(qv.name())]).await;
    for v in [&small, &large, &shared, &foreign, &shared_q] {
        d.take(std::slice::from_ref(&v.1)).await;
    }
    d.objects.store().insert(stray.1.clone()).unwrap();

    let opened_again = std::cell::Cell::new(false);
    let check = |d: &Device| {
        let is = |p: &PolicyId, n: &Name| {
            let got = d.policy.is_of(p, n);
            assert_eq!(d.policy.is_of(p, &with_digest(n)), got, "{n}");
            got
        };
        let reads = |c: &Counting| c.reads.load(Ordering::SeqCst);
        let before = (reads(&ds), reads(&d.records));
        for v in [&s.pv, &small.0, &large.0, &shared.0] {
            assert!(is(p, v.name()) && !is(&q, v.name()));
        }
        for v in [&qv, &foreign.0, &shared_q.0] {
            assert!(is(&q, v.name()) && !is(p, v.name()));
        }
        for x in pieces(&large.0, &own) {
            assert!(is(p, &x) && !is(&q, &x), "{x}");
        }
        for x in pieces(&foreign.0, &other) {
            assert!(is(&q, &x) && !is(p, &x), "{x}");
        }
        for x in pieces(&shared.0, &both) {
            assert!(is(p, &x) && is(&q, &x), "{x}");
        }
        // A packet the index may lack, a name nobody made, a piece of no value.
        assert_eq!(is(p, stray.0.name()), opened_again.get());
        let c = small.0.name().components();
        let made_up = Name::from_components(c[..c.len() - 1].iter().cloned())
            .append_component(NameComponent::new(162, Bytes::from_static(&[8; 32])));
        assert!(!is(p, &made_up));
        for x in pieces(&large.0, b"nobody's") {
            assert!(!is(p, &x));
        }
        // Every prefix of a version's name and of a piece's, and what is longer.
        let of = pieces(&large.0, &own);
        for full in [large.0.name(), &of[0], &of[of.len() - 1]] {
            let c = full.components();
            for at in 0..c.len() {
                assert!(!is(p, &Name::from_components(c[..at].iter().cloned())));
            }
            assert!(!d.policy.is_of(p, &full.clone().append("more")));
            assert!(!d.policy.is_of(p, &with_digest(&with_digest(full))));
        }
        assert_eq!((reads(&ds), reads(&d.records)), before, "no store is read");
    };
    check(&d);

    // Another copy, a tombstone's removal and a restart leave it; so does a record made
    // before the index knew of values in pieces.
    d.take(std::slice::from_ref(&large.1)).await;
    check(&d);
    let certs = Arc::clone(&d.certs);
    let d = d.restart(certs).await;
    opened_again.set(true);
    check(&d);
    let at = key("idx", Some(large.0.name()));
    let old = d.records.get(&at).unwrap();
    let mut r = TlvReader::new(old);
    let mut w = TlvWriter::new();
    let mut left_out = 0;
    while !r.is_empty() {
        let (t, v) = r.read_tlv().unwrap();
        if t == 13 {
            left_out += 1;
        } else {
            w.write_tlv(t, &v);
        }
    }
    assert_eq!(left_out, 1);
    d.records.insert(at, w.finish());
    let certs = Arc::clone(&d.certs);
    let d = d.restart(certs).await;
    check(&d);
}

/// Ten thousand versions of one object with one value: each answer is a lookup.
#[tokio::test]
async fn jp1_ten_thousand_versions_are_not_walked() {
    let s = setup().await;
    let d = &s.d;
    let value = vec![1u8; 9_000];
    let v = s.bob.data(&s.pv, &oid(&n("/bob"), "x"), &value).await;
    d.take(&[s.pv_wire(), v.1.clone()]).await;
    let c = v.0.name().components();
    let at = |i: u32| {
        let mut vd = [7u8; 32];
        vd[..4].copy_from_slice(&i.to_be_bytes());
        Name::from_components(c[..c.len() - 1].iter().cloned())
            .append_component(NameComponent::new(162, Bytes::copy_from_slice(&vd)))
    };
    {
        let mut st = d.policy.st();
        let one = st.vers[v.0.name()].clone();
        for i in 0..10_000u32 {
            let mut more = one.clone();
            more.v = VersionName::parse(at(i)).unwrap();
            more.wseq = u64::from(i) + 2;
            index(&mut st, more);
        }
    }
    let piece = pieces(&v.0, &value).remove(0);
    let began = Instant::now();
    for i in 0..20_000u32 {
        assert_eq!(d.policy.is_of(&s.p, &at(i)), i < 10_000);
        assert!(d.policy.is_of(&s.p, &piece));
    }
    let took = began.elapsed();
    assert!(took < Duration::from_secs(8), "a walk: {took:?}");
}

//! rv1–rv6: revocation sources (K1–K6).

use std::sync::Arc;

use ndn_object::{KIND_DATA_MIN, KIND_POL};
use ndn_packet::Name;
use ndn_refusal::NextStep::{AskOwner, FixLocal};
use ndn_refusal::Refused;
use ndn_security::{CertCache, Keyring, MemorySuspectStore};

use super::authority::with_removal;
use super::judge::{by_hand, setup};
use super::world::*;
use super::{Raw, n, raw};
use crate::{Revocation, RevocationSource, Signer};

/// Validate `w` on `d`'s validator so stage 1c records it as first verified now.
async fn record(d: &Device, w: &bytes::Bytes) {
    let data = ndn_packet::Data::decode(w.clone()).unwrap();
    assert!(matches!(
        d.validator.validate_durable(&data).await,
        ndn_security::ValidationResult::Valid(_)
    ));
}

#[tokio::test]
async fn rv1_marks_keep_what_was_recorded_and_its_chain() {
    let s = setup().await;
    let d = &s.d;
    d.take(&[s.pv_wire()]).await;
    let bo = oid(&n("/bob"), "x");
    let (d0, w0) = s.bob.data(&s.pv, &bo, b"0").await;
    let (d1, w1) = s.bob.data(&s.pv, &bo, b"1").await;
    let (d2, w2) = s.bob.data(&s.pv, &bo, b"2").await;
    d.take(&[w0, w1.clone(), w2]).await;
    record(d, &w1).await;
    set_clock(3_000);
    d.mark(&s.pp.bob, 2_000);
    assert!(valid(&d.judge(&d1).await));
    assert!(
        valid(&d.judge(&d0).await),
        "reached by WPREV from a recorded tip"
    );
    refused(&d.judge(&d2).await, AskOwner, 38);
}

#[tokio::test]
async fn rv2_no_record_keeps_nothing_and_exact_readmits() {
    let s = setup().await;
    let d = &s.d;
    d.take(&[s.pv_wire()]).await;
    let (v, w) = s.bob.data(&s.pv, &oid(&n("/bob"), "x"), b"x").await;
    d.take(&[w]).await;
    set_clock(3_000);
    d.mark(&s.pp.bob, 2_000);
    refused(&d.judge(&v).await, AskOwner, 38);
    let f = full(&d.objects, &v);
    d.adopt(revoking(&s.pp.roots["bob"], 2, &s.pp.bob, &[f]));
    assert!(valid(&d.judge(&v).await));
}

#[tokio::test]
async fn rv3_context_exact_honoured_ranges_ignored() {
    let s = setup().await;
    let d = &s.d;
    d.take(&[s.pv_wire()]).await;
    let bo = oid(&n("/bob"), "x");
    let (v1, w1) = s.bob.data(&s.pv, &bo, b"1").await;
    let (v2, w2) = s.bob.data(&s.pv, &bo, b"2").await;
    d.take(&[w1, w2]).await;
    let mut ctx = revoking(&s.pp.roots["bob"], 2, &s.pp.bob, &[full(&d.objects, &v1)]);
    let mut cut = ctx.revocation_cut(&s.pp.bob.name).unwrap().clone();
    cut.add_run(&v2.object_prefix(), 1, 100);
    ctx = ctx.with_revocation_cut(cut);
    d.adopt(ctx);
    assert!(valid(&d.judge(&v1).await));
    refused(&d.judge(&v2).await, AskOwner, 38);
}

/// A key is ended by its name: another one certified under it, for the CA goes on after a removal,
/// is ended too, and the packets the cut lets in are those of the key it names.
#[tokio::test]
async fn another_key_under_a_revoked_name_is_revoked_too() {
    let s = setup().await;
    let d = &s.d;
    d.take(&[s.pv_wire()]).await;
    let (v, w) = s.bob.data(&s.pv, &oid(&n("/bob"), "x"), b"1").await;
    d.take(std::slice::from_ref(&w)).await;
    assert!(valid(&d.judge(&v).await));
    let key = &s.pp.bob;
    let own = ndn_security::public_key_digest(&key.raw());
    for (version, digest, kept) in [(2, [7; 32], false), (3, own, true)] {
        let mut cut = ndn_security::RevocationCut::new(key.name.clone());
        cut.set_key_digest(digest);
        cut.readmit(full(&d.objects, &v)).unwrap();
        d.adopt(
            context(&s.pp.roots["bob"], version)
                .with_revocation(key.name.clone())
                .with_revocation_cut(cut),
        );
        match kept {
            true => assert!(valid(&d.judge(&v).await)),
            false => refused(&d.judge(&v).await, AskOwner, 38),
        }
        // As the validator has it.
        let data = ndn_packet::Data::decode(w.clone()).unwrap();
        let judged = d.validator.validate_durable(&data).await;
        let counts = matches!(judged, ndn_security::ValidationResult::Valid(_));
        assert_eq!(counts, kept, "{judged:?}");
    }
}

/// lt2: a cut that says only when its key was lost keeps nothing the key wrote.
#[tokio::test]
async fn lt2_a_context_s_cut_with_only_a_time_keeps_nothing() {
    let s = setup().await;
    let d = &s.d;
    d.take(&[s.pv_wire()]).await;
    let (v, w) = s.bob.data(&s.pv, &oid(&n("/bob"), "x"), b"1").await;
    d.take(&[w]).await;
    assert!(valid(&d.judge(&v).await));
    let key = &s.pp.bob;
    for digest in [None, Some(ndn_security::public_key_digest(&key.raw()))] {
        let mut cut = ndn_security::RevocationCut::new(key.name.clone());
        cut.set_lost_at(u64::MAX);
        if let Some(d) = digest {
            cut.set_key_digest(d);
        }
        assert!(cut.names_nothing());
        let version = if digest.is_none() { 2 } else { 3 };
        d.adopt(
            context(&s.pp.roots["bob"], version)
                .with_revocation(key.name.clone())
                .with_revocation_cut(cut),
        );
        refused(&d.judge(&v).await, AskOwner, 38);
    }
}

/// A source answering `Revoked` with nothing kept, or failing to read.
struct Fixed(Option<bool>);

impl RevocationSource for Fixed {
    fn revocation(&self, signer: &Signer, _w: &Name) -> Result<Revocation, Refused> {
        match self.0 {
            None => Err(Refused {
                reason: ndn_refusal::Reason::new(FixLocal, 3),
                why: "unreadable".into(),
                retry_after_ms: None,
            }),
            Some(true) if signer.person == n("/bob") => Ok(Revocation::Revoked {
                cuts: Vec::new(),
                exact: Vec::new(),
            }),
            _ => Ok(Revocation::NotRevoked),
        }
    }
    fn generation(&self, _: &[u8; 32]) -> u64 {
        1
    }
    fn manifest(&self, _: &Name) -> Result<crate::Manifest, Refused> {
        Ok(Vec::new())
    }
    fn manifest_generation(&self) -> u64 {
        1
    }
}

#[tokio::test]
async fn rv4_every_source_must_pass() {
    let s = setup().await;
    let (v, w) = s.bob.data(&s.pv, &oid(&n("/bob"), "x"), b"x").await;
    let mk = |src: Fixed| {
        let pp = &s.pp;
        async move {
            let keyring = Arc::new(Keyring::new());
            for root in pp.roots.values() {
                keyring.adopt(Arc::new(context(root, 1))).unwrap();
            }
            let certs = Arc::new(CertCache::new());
            for d in pp.devices() {
                certs.insert(d.certified_by(&pp.roots[&d.person().to_string()[1..]], 0, u64::MAX));
            }
            Device::with(
                &pp.k3,
                keyring,
                certs,
                Arc::new(ndn_sync::MemoryStore::new()),
                Arc::new(Counting::default()),
                vec![Arc::new(Fixed(Some(false))), Arc::new(src)],
            )
            .await
        }
    };
    let one = mk(Fixed(Some(true))).await;
    one.take(&[s.pv_wire(), w.clone()]).await;
    refused(&one.judge(&v).await, AskOwner, 38);
    let broken = mk(Fixed(None)).await;
    broken.take(&[s.pv_wire(), w]).await;
    refused(&broken.judge(&v).await, FixLocal, 34);
    let _ = MemorySuspectStore::new();
}

#[tokio::test]
async fn rv5_thief_pol_versions_are_never_admitted_by_exact_or_cut() {
    let s = setup().await;
    let d = &s.d;
    d.take(&[s.pv_wire()]).await;
    let thief = Pen::new(&s.pp.k1);
    let po = oid(&n("/o"), "photos");
    let (pt, ptw) = thief
        .pol(&po, vec![s.pv.clone()], &body(&[&s.pp.bob, &s.pp.mallory]))
        .await;
    let mallory = Pen::new(&s.pp.mallory);
    let (m, mw) = mallory.data(&pt, &oid(&n("/mallory"), "m"), b"m").await;
    d.take(&[ptw, mw]).await;
    let f = full(&d.objects, &pt);
    d.adopt(revoking(&s.pp.o_root, 2, &s.pp.k1, &[f]));
    refused(&d.judge(&pt).await, AskOwner, 38);
    refused(&d.judge(&m).await, AskOwner, 37);
    // Hidden below a K2 data tip (K1 marked on the owner's devices): not in force.
    let o = &s.owner;
    let (pt2, pt2w) = thief
        .pol(&po, vec![s.pv.clone()], &body(&[&s.pp.bob, &s.pp.carol]))
        .await;
    let (tip, tipw) = thief.data(&s.pv, &oid(&n("/o"), "t"), b"t").await;
    o.take(&[pt2w, tipw.clone()]).await;
    record(o, &tipw).await;
    set_clock(9_000);
    o.mark(&s.pp.k1, 8_000);
    refused(&o.judge(&pt2).await, AskOwner, 38);
    assert!(valid(&o.judge(&tip).await));
    // K2 and K4 both revoke K1: only K4's exact decides data.
    o.adopt(revoking(&s.pp.o_root, 2, &s.pp.k1, &[]));
    refused(&o.judge(&tip).await, AskOwner, 38);
    let _ = (
        KIND_POL,
        with_removal,
        by_hand,
        Raw::clone,
        raw as fn(&_, &_) -> _,
    );
}

#[tokio::test]
async fn rv6_a_foreign_context_naming_a_victim_s_digest_has_no_effect() {
    let s = setup().await;
    let d = &s.d;
    d.take(&[s.pv_wire()]).await;
    let alice = Pen::new(&s.pp.alice);
    let body_ = body(&[&s.pp.bob, &s.pp.alice]);
    let r = s.owner.change(&s.p, body_).await;
    let (a, aw) = alice.data(&r, &oid(&n("/alice"), "a"), b"a").await;
    d.take(&[s.owner.wire(r.name()), aw]).await;
    let mut cut = ndn_security::RevocationCut::new(s.pp.mallory.name.clone());
    cut.set_key_digest(ndn_security::public_key_digest(&s.pp.alice.raw()));
    d.adopt(
        context(&s.pp.roots["mallory"], 2)
            .with_revocation(s.pp.mallory.name.clone())
            .with_revocation_cut(cut),
    );
    assert!(valid(&d.judge(&a).await));
    let _ = KIND_DATA_MIN;
}

/// W1n security (LinkSec):
/// (a) an already-revoked `pol` arriving post-revocation (both over the in-force head and over a
///     fallen removal) never yields `writer` or `reader` and never hides the removal;
/// (b) a pre-patch tombstone lacking field 16 with `acl: Some(..)` yields `{ false, false }`;
/// (c) a fallen removal beneath another fallen head still yields `{ false, false }`.
#[tokio::test]
async fn w1n_fallen_access_rejects_post_revocation_old_tombs_and_hidden_removals() {
    use crate::Removal;
    use ndn_sync::DataStore as _;
    let pp = people();
    let owner = Device::new(&pp, &pp.k2).await;
    let k1 = Pen::new(&pp.k1);
    let pol_oid = oid(&n("/o"), "shared");
    let acl_name = n("/o")
        .append_component(ndn_packet::NameComponent::keyword(
            bytes::Bytes::from_static(b"acl"),
        ))
        .append([1u8; 16])
        .append_component(ndn_packet::NameComponent::new(
            ndn_packet::tlv_type::VERSION_DIGEST,
            bytes::Bytes::from_static(&[2u8; 32]),
        ));
    let mut b1 = body(&[]);
    b1.acl = Some(acl_name.clone());
    let (p, v1) = owner.create(&pol_oid, b1).await;
    let v1w = owner.wire(v1.name());

    // (a1) Already-revoked pol arriving post-revocation over the in-force head: must not grant
    // writer or reader in fallen_access.
    {
        let bob = Device::new(&pp, &pp.bob).await;
        bob.take(std::slice::from_ref(&v1w)).await;
        bob.adopt(revoking(&pp.o_root, 2, &pp.k1, &[]));
        let mut b_thief = body(&[&pp.bob]);
        b_thief.acl = Some(acl_name.clone());
        let (_, tw) = k1.pol(&pol_oid, vec![v1.clone()], &b_thief).await;
        bob.take(&[tw]).await;
        let fa = bob.policy.fallen_access(&p).await.unwrap();
        assert_eq!(
            fa,
            crate::FallenAccess::default(),
            "post-revocation pol over head: {fa:?}"
        );
    }

    // (a2) Already-revoked pol arriving post-revocation over a fallen removal: must not hide the
    // removal or grant writer/reader.
    {
        let bob = Device::new(&pp, &pp.bob).await;
        bob.take(std::slice::from_ref(&v1w)).await;
        let mut b_rem = body(&[]);
        b_rem.acl = Some(acl_name.clone());
        b_rem.removes.push(Removal {
            person: pp.bob.person(),
            rid: [1; 16],
            cuts: Vec::new(),
        });
        let (v_rem, v_rem_w) = k1.pol(&pol_oid, vec![v1.clone()], &b_rem).await;
        bob.take(&[v_rem_w]).await;
        bob.adopt(revoking(&pp.o_root, 2, &pp.k1, &[]));
        // Trigger conversion of v_rem to Tomb with removed=true.
        assert_eq!(bob.policy.policy_heads(&p).await.unwrap(), vec![v1.clone()]);
        let mut b_thief = body(&[&pp.bob]);
        b_thief.acl = Some(acl_name.clone());
        let (_, tw) = k1.pol(&pol_oid, vec![v_rem.clone()], &b_thief).await;
        bob.take(&[tw]).await;
        let fa = bob.policy.fallen_access(&p).await.unwrap();
        assert_eq!(
            fa,
            crate::FallenAccess::default(),
            "post-revocation pol over fallen removal: {fa:?}"
        );
    }

    // (b) Pre-patch tombstone lacking field 16 with `acl: Some(..)`: returns { false, false }.
    {
        let bob = Device::new(&pp, &pp.bob).await;
        bob.take(std::slice::from_ref(&v1w)).await;
        let mut b2 = body(&[&pp.bob]);
        b2.acl = Some(acl_name.clone());
        let (v2, v2w) = k1.pol(&pol_oid, vec![v1.clone()], &b2).await;
        bob.take(&[v2w]).await;
        bob.adopt(revoking(&pp.o_root, 2, &pp.k1, &[]));
        assert_eq!(bob.policy.policy_heads(&p).await.unwrap(), vec![v1.clone()]);
        // Strip field 16 from the stored tombstone record (as a pre-patch store would have) and
        // reload the policy.
        let idx_key = n("/localhost/ndn-policy/idx").append_component(
            ndn_packet::NameComponent::generic(v2.name().encode_to_tlv()),
        );
        let raw_rec = bob.records.get(&idx_key).expect("tombstone record stored");
        let mut r = ndn_tlv::TlvReader::new(raw_rec);
        let mut w = ndn_tlv::TlvWriter::new();
        let mut stripped = false;
        while !r.is_empty() {
            let (typ, val) = r.read_tlv().unwrap();
            if typ == 16 {
                stripped = true;
            } else {
                w.write_tlv(typ, &val);
            }
        }
        assert!(stripped, "expected field 16 in tombstone record");
        bob.records.insert(idx_key, w.finish());
        let certs = Arc::clone(&bob.certs);
        let reopened = bob.restart(certs).await;
        let fa = reopened.policy.fallen_access(&p).await.unwrap();
        assert_eq!(
            fa,
            crate::FallenAccess::default(),
            "pre-patch tombstone without field 16: {fa:?}"
        );
    }

    // (c) A fallen removal beneath another fallen head (both held before revocation) still keeps
    // AskOwner ({ false, false }).
    {
        let bob = Device::new(&pp, &pp.bob).await;
        bob.take(std::slice::from_ref(&v1w)).await;
        let mut b_rem = body(&[]);
        b_rem.acl = Some(acl_name.clone());
        b_rem.removes.push(Removal {
            person: pp.bob.person(),
            rid: [1; 16],
            cuts: Vec::new(),
        });
        let (v_rem, v_rem_w) = k1.pol(&pol_oid, vec![v1.clone()], &b_rem).await;
        // Another fallen pol built over v_rem that lifts nothing (drops the removal — D3.4 would
        // refuse it while unrevoked, or a second version lifting it):
        let mut b_over = body(&[&pp.bob]);
        b_over.acl = Some(acl_name.clone());
        let (_, v_over_w) = k1.pol(&pol_oid, vec![v_rem.clone()], &b_over).await;
        bob.take(&[v_rem_w, v_over_w]).await;
        bob.adopt(revoking(&pp.o_root, 2, &pp.k1, &[]));
        assert_eq!(bob.policy.policy_heads(&p).await.unwrap(), vec![v1.clone()]);
        let fa = bob.policy.fallen_access(&p).await.unwrap();
        assert_eq!(
            fa,
            crate::FallenAccess::default(),
            "fallen removal beneath another fallen head: {fa:?}"
        );
    }
}

//! pw3, pj9–pj11, pa58, pa59, pa61: access lists in `ndn-policy` (stage 4): `P_ACL`'s owner,
//! the sealed-version step (J1), step 4's scope for data kinds only, lists and `P_KEEP` in
//! merges (P1, P2), and A4 extended to `acl` and `key`.

use std::sync::Arc;

use bytes::Bytes;
use ndn_object::{
    Draft, KIND_ACL, KIND_CAP, KIND_DATA_MIN, KIND_KEY, KIND_POL, ObjectRoot, Oid, Value,
    VersionName,
};
use ndn_packet::tlv_type::VERSION_DIGEST;
use ndn_packet::{Name, NameComponent};
use ndn_refusal::NextStep::{AskOwner, FixRequest};
use ndn_security::RecordBound;
use ndn_sync::MemoryStore;

use super::judge::{S, setup};
use super::world::*;
use super::{is, n};
use crate::{Admitted, Caps, Keep, PolicyBody, PolicyId, Verdict};

/// The list of `p` (one per policy, D4.2).
pub(crate) fn lid(p: &PolicyId) -> Oid {
    let mut id = p.pid.encode_to_tlv().to_vec();
    id.extend_from_slice(b"acl");
    Oid {
        root: ObjectRoot::derived(&p.owner, &id),
        readable: Vec::new(),
    }
}

/// A list-version Name of `w`'s list `root` that no one signed.
fn list_name(w: &Name, root: &ObjectRoot, vd: u8) -> Name {
    w.clone()
        .append_component(NameComponent::keyword(Bytes::from_static(b"acl")))
        .append_component(NameComponent::generic(Bytes::copy_from_slice(&root.0)))
        .append_component(NameComponent::new(
            VERSION_DIGEST,
            Bytes::from(vec![vd; 32]),
        ))
}

/// `writers` and every oid in scope, with `P_ACL` = `acl`.
fn listed(writers: &[&Key], acl: Option<&VersionName>) -> PolicyBody {
    PolicyBody {
        acl: acl.map(|a| a.name().clone()),
        ..body(writers)
    }
}

/// A version `dev` puts under `pv`, indexed by `dev`'s policy.
async fn put(
    dev: &Device,
    pv: &VersionName,
    oid: Option<Oid>,
    kind: u64,
    parents: Vec<VersionName>,
    value: Value,
) -> VersionName {
    let claim = dev.claim(&pv.pid()).await;
    let v = dev
        .objects
        .put(Draft {
            oid,
            kind,
            parents,
            policy: Some(pv.clone()),
            claim,
            value,
            path: None,
        })
        .await
        .unwrap();
    dev.policy.refresh().await.unwrap();
    v
}

/// A list version of `p` under `pv` superseding `parents`.
async fn list(
    dev: &Device,
    p: &PolicyId,
    pv: &VersionName,
    parents: Vec<VersionName>,
    tag: &[u8],
) -> VersionName {
    let value = Value::Plain(Bytes::copy_from_slice(tag));
    put(dev, pv, Some(lid(p)), KIND_ACL, parents, value).await
}

/// A key packet of list version `a` for reader tag `b`, under `pv`.
async fn packet(dev: &Device, pv: &VersionName, a: &VersionName, b: u8) -> VersionName {
    let oid = Oid {
        root: a.root(),
        readable: vec![
            NameComponent::generic(Bytes::copy_from_slice(&a.digest())),
            NameComponent::generic(Bytes::from(vec![b; 16])),
        ],
    };
    let value = Value::Plain(Bytes::from_static(b"wrapped"));
    put(dev, pv, Some(oid), KIND_KEY, Vec::new(), value).await
}

/// A data version `pen` seals under list version `acl`, naming `pv`.
async fn sealed(pen: &Pen, pv: &VersionName, acl: &Name) -> (VersionName, Bytes) {
    let claim = pen.claim(&pv.pid(), 1).await;
    let v = pen
        .objects
        .put(Draft {
            oid: None,
            kind: KIND_DATA_MIN,
            parents: Vec::new(),
            policy: Some(pv.clone()),
            claim,
            value: Value::Sealed {
                acl: acl.clone(),
                ct: Bytes::from_static(b"ciphertext"),
            },
            path: None,
        })
        .await
        .unwrap();
    let w = pen.wire(&v);
    (v, w)
}

#[tokio::test]
async fn pw3_p_acl_names_a_list_version_of_the_owner() {
    let s = setup().await;
    let mallory_list = list_name(&n("/mallory"), &lid(&s.p).root, 7);
    let mut bad = body(&[&s.pp.bob]);
    bad.acl = Some(mallory_list.clone());
    // At admission: a pol version (signed by O's laptop) naming Mallory's list.
    let laptop = Pen::new(&s.pp.k1);
    let (_, w) = laptop
        .pol(&oid(&n("/o"), "photos"), vec![s.pv.clone()], &bad)
        .await;
    s.d.take(&[s.pv_wire()]).await;
    let e = s.d.admit(&w).await.unwrap_err();
    assert!(is(&e, FixRequest, 36), "{e:?}");
    // And `change` refuses to sign one.
    let claim = s.owner.claim(&s.p.pid).await;
    let e = s.owner.policy.change(&claim, &s.p, bad).await.unwrap_err();
    assert!(is(&e, FixRequest, 36), "{e:?}");
    // O's list with a readable component is not a list version either.
    let mut readable = body(&[&s.pp.bob]);
    readable.acl = Some(
        n("/o")
            .append_component(NameComponent::keyword(Bytes::from_static(b"acl")))
            .append_component(NameComponent::generic(Bytes::copy_from_slice(
                &lid(&s.p).root.0,
            )))
            .append_component(NameComponent::generic(Bytes::from_static(b"x")))
            .append_component(NameComponent::new(VERSION_DIGEST, Bytes::from(vec![1; 32]))),
    );
    let e = s
        .owner
        .policy
        .change(&claim, &s.p, readable)
        .await
        .unwrap_err();
    assert!(is(&e, FixRequest, 36), "{e:?}");
    // O's own list version is taken.
    let a = list(&s.owner, &s.p, &s.pv, Vec::new(), b"a").await;
    s.owner.change(&s.p, listed(&[&s.pp.bob], Some(&a))).await;
}

/// pj13: a value in clear counts nowhere under a policy whose id says that it is for few, also
/// while its rules name no list; under any other id it counts.
#[tokio::test]
async fn pj13_nothing_in_clear_counts_where_the_id_says_few() {
    let s = setup().await;
    for (word, few) in [("private", true), ("shared", true), ("shares", false)] {
        let (_, pv) = (s.owner)
            .create(&oid(&n("/o"), word), body(&[&s.pp.bob]))
            .await;
        s.d.take(&[s.owner.wire(pv.name())]).await;
        let mine = super::changes::link(&s.pp.bob, &pv, &oid(&n("/bob"), "x"), 1, None, 1);
        let (v, w) = super::changes::sign(&s.pp.bob, &mine);
        s.d.take(&[w]).await;
        match few {
            true => refused(&s.d.judge(&v).await, AskOwner, 42),
            false => assert!(valid(&s.d.judge(&v).await)),
        }
    }
}

#[tokio::test]
async fn pj9_the_sealed_version_step() {
    let s = setup().await;
    let S {
        pp, owner, d, p, ..
    } = &s;
    let bob = &s.bob;
    // O's list: A0 ← A1 ← A2 (one list, three versions).
    let a0 = list(owner, p, &s.pv, Vec::new(), b"0").await;
    let a1 = list(owner, p, &s.pv, vec![a0.clone()], b"1").await;
    let a2 = list(owner, p, &s.pv, vec![a1.clone()], b"2").await;
    // The laptop (K1): a list-less pk0, then pk naming A1.
    let laptop = Device::new(pp, &pp.k1).await;
    laptop.take(&[s.pv_wire()]).await;
    let pk0 = laptop.change(p, body(&[&pp.bob, &pp.carol])).await;
    let pk = laptop
        .change(p, listed(&[&pp.bob, &pp.carol], Some(&a1)))
        .await;
    let pol_wires = [s.pv_wire(), laptop.wire(pk0.name()), laptop.wire(pk.name())];
    d.take(&pol_wires).await;
    let mallory_list = list_name(&n("/mallory"), &lid(p).root, 9);
    // Under pk (in force, P_ACL = A1).
    let (ok, okw) = sealed(bob, &pk, a1.name()).await;
    let (old, oldw) = sealed(bob, &pk, a2.name()).await;
    let (mal, malw) = sealed(bob, &pk, &mallory_list).await;
    let (none, nonew) = sealed(bob, &pk0, a1.name()).await;
    let (plain, plainw) = bob.data(&pk, &oid(&n("/bob"), "p"), b"plain").await;
    let (early, earlyw) = bob.data(&pk0, &oid(&n("/bob"), "e"), b"early").await;
    let (old0, old0w) = sealed(bob, &pk, a0.name()).await;
    let data = [okw, oldw, malw, nonew, plainw, earlyw, old0w];
    d.take(&data).await;
    let mut all = vec![ok.clone(), old.clone(), mal.clone(), none.clone()];
    all.extend([plain.clone(), early.clone(), old0.clone()]);
    all.sort();
    assert_eq!(
        d.policy.held_data(p).await.unwrap(),
        all,
        "every held data version"
    );
    assert!(valid(&d.judge(&ok).await), "ACL_REF = P_ACL(Pv)");
    refused(&d.judge(&old).await, AskOwner, 40);
    refused(&d.judge(&mal).await, FixRequest, 48);
    refused(&d.judge(&none).await, AskOwner, 41);
    refused(&d.judge(&plain).await, AskOwner, 42);
    assert!(
        valid(&d.judge(&early).await),
        "plain history before the list"
    );
    // D3.10: K1 is revoked; a head gains a list (A2).
    let ctx = std::sync::Arc::new(revoking(&pp.o_root, 2, &pp.k1, &[]));
    owner.take(&pol_wires).await;
    // Before the owner's device hears of it, it builds on them.
    let over = listed(&[&pp.bob, &pp.carol], Some(&a1));
    let over = owner.change(p, over).await;
    owner.adopt(ctx.clone());
    let head = owner
        .change(p, listed(&[&pp.bob, &pp.carol], Some(&a2)))
        .await;
    // A device that held pk's body (now a tombstone), and a late joiner that never did.
    d.adopt(ctx.clone());
    let late = Device::new(pp, &pp.k3).await;
    late.adopt(ctx.clone());
    // The root device keeps K1's bodies until its run is done.
    let root = Device::new(pp, &pp.o_root).await;
    root.take(&pol_wires).await;
    set_clock(5_000);
    root.mark(&pp.k1, 4_000);
    for dev in [d, &late, &root] {
        dev.take(&pol_wires).await;
        dev.take(&[owner.wire(over.name()), owner.wire(head.name())])
            .await;
        dev.take(&data).await;
        // Whose list it is, and so whether that one still counts, isn't known without it.
        assert_eq!(unproven(&dev.judge(&ok).await), [a1.name().clone()]);
        dev.take(&[owner.wire(a1.name())]).await;
        assert!(valid(&dev.judge(&ok).await), "under pk's own P_ACL");
        refused(&dev.judge(&old0).await, AskOwner, 40);
        assert!(valid(&dev.judge(&early).await), "plain under list-less pk0");
        refused(&dev.judge(&plain).await, AskOwner, 42);
    }
    // The tombstone and the body hold the same Names.
    assert_eq!(
        late.policy.st().vers[pk.name()].acl.as_ref(),
        Some(a1.name())
    );
    assert!(matches!(
        root.policy.st().vers[pk.name()].body,
        crate::policy::Body::Full(_)
    ));
    assert!(matches!(
        d.policy.st().vers[pk.name()].body,
        crate::policy::Body::Tomb
    ));
    // Nothing is fetched: no verdict is Unproven.
    for v in [&ok, &old0, &early, &plain] {
        assert!(!matches!(d.judge(v).await, Verdict::Unproven { .. }));
    }
}

/// J1 under D3.10: the list that a revoked key's rules name counts if somebody else signed it,
/// or the revoked key before it was lost: this device recorded it then, or the revocation says
/// so. What an honest writer sealed for a thief's list, which nobody can open, stands nowhere,
/// and what was there before does.
#[tokio::test]
async fn pj11_a_thief_s_list_counts_for_nothing() {
    let s = setup().await;
    let S { pp, d, p, bob, .. } = &s;
    let laptop = Device::new(pp, &pp.k1).await;
    laptop.take(&[s.pv_wire()]).await;
    let mine = list(&laptop, p, &s.pv, Vec::new(), b"mine").await;
    let rules = laptop.change(p, listed(&[&pp.bob], Some(&mine))).await;
    let (before, before_w) = sealed(bob, &rules, mine.name()).await;
    // Another of the owner's devices goes on from there.
    let photos = oid(&n("/o"), "photos");
    let on = listed(&[&pp.bob], Some(&mine));
    let over = vec![rules.clone()];
    let (_, goes_on) = Pen::new(&pp.k2).pol(&photos, over, &on).await;
    let honest = [
        s.pv_wire(),
        laptop.wire(mine.name()),
        laptop.wire(rules.name()),
        before_w,
        goes_on,
    ];
    d.take(&honest).await;
    set_clock(6_000);
    let theirs = list(&laptop, p, &rules, vec![mine.clone()], b"theirs").await;
    let rules = laptop.change(p, listed(&[&pp.bob], Some(&theirs))).await;
    let (after, after_w) = {
        let claim = bob.claim(&p.pid, 1).await;
        let oid = Oid {
            root: before.root(),
            readable: Vec::new(),
        };
        let draft = Draft {
            oid: Some(oid),
            kind: KIND_DATA_MIN,
            parents: vec![before.clone()],
            policy: Some(rules.clone()),
            claim,
            value: Value::Sealed {
                acl: theirs.name().clone(),
                ct: Bytes::from_static(b"nobody opens it"),
            },
            path: None,
        };
        let v = bob.objects.put(draft).await.unwrap();
        let w = bob.wire(&v);
        (v, w)
    };
    let stolen = [
        laptop.wire(theirs.name()),
        laptop.wire(rules.name()),
        after_w,
    ];
    d.take(&stolen).await;
    let winner = async |d: &Device| d.policy.heads(p, &before.pid()).await.unwrap().winner;
    assert_eq!(winner(d).await, Some(after.clone()));
    d.mark(&pp.k1, 5_000);
    assert_eq!(winner(d).await, Some(before.clone()));
    refused(&d.judge(&after).await, AskOwner, 35);

    d.adopt(revoking(&pp.o_root, 2, &pp.k1, &[]));
    assert_eq!(winner(d).await, Some(before.clone()));
    refused(&d.judge(&after).await, AskOwner, 35);
    // Nor once a device that hadn't heard of the loss built on those rules.
    let over = listed(&[&pp.bob], Some(&mine));
    let over = Pen::new(&pp.k2)
        .pol(&photos, vec![rules.clone()], &over)
        .await;
    d.take(&[over.1]).await;
    assert_eq!(winner(d).await, Some(before.clone()));
    refused(&d.judge(&after).await, AskOwner, 40);

    // Others join later: the laptop's own list counts for them, as rules in force name it, and
    // whether the revocation does or not.
    for exact in [vec![full(&laptop.objects, &mine)], vec![]] {
        let late = Device::new(pp, &pp.alice).await;
        late.adopt(revoking(&pp.o_root, 2, &pp.k1, &exact));
        late.take(&honest).await;
        late.take(&stolen).await;
        assert_eq!(winner(&late).await, Some(before.clone()));
        refused(&late.judge(&after).await, AskOwner, 35);
    }
}

/// D3.10 after a recovery: `O`'s new context has another anchor, and nothing certifies the lost
/// laptop's key any more. Its rules and list count as before for what Bob wrote under them, on a
/// device that held them, also after a restart, and on a new one, whatever comes first: the
/// checkpoint that another of `O`'s devices signed names them. Rules that nothing names stay out,
/// though they say that the laptop signed them.
#[tokio::test]
async fn pj12_a_lost_root_takes_nobody_else_s_values_with_it() {
    let s = setup().await;
    let S { pp, owner, bob, .. } = &s;
    let laptop = Device::new(pp, &pp.k1).await;
    let folder = oid(&n("/o"), "album");
    let (p, first) = laptop.create(&folder, body(&[&pp.bob])).await;
    let p = &p;
    let a = list(&laptop, p, &first, Vec::new(), b"a").await;
    let rules = laptop.change(p, listed(&[&pp.bob], Some(&a))).await;
    let (v, vw) = sealed(bob, &rules, a.name()).await;
    let (plain, plain_w) = bob.data(&first, &oid(&n("/bob"), "p"), b"plain").await;
    let there = [
        laptop.wire(first.name()),
        laptop.wire(a.name()),
        laptop.wire(rules.name()),
        vw,
        plain_w,
    ];
    owner.take(&there).await;
    let held = Device::new(pp, &pp.alice).await;
    held.take(&there).await;
    set_clock(6_000);
    owner.mark(&pp.k1, 5_000);
    let claim = owner.claim(&p.pid).await;
    let bound = RecordBound {
        held_before_ms: Some(5_000),
    };
    let keys = [(pp.k1.digest(), bound)];
    let made = owner.policy.ratify(&claim, p, &keys).await.unwrap();
    let checkpoint = owner.wire(made.checkpoints[0].name());

    // The recovery: another root, which certifies the devices that are left.
    let root = Key::new("/o/KEY/9", 90);
    let replaces = |d: &Device| {
        let mut cut = ndn_security::RevocationCut::new(pp.k1.name.clone());
        cut.set_lost_at(5_000);
        let ctx = context(&root, 2)
            .with_revocation(pp.o_root.name.clone())
            .with_revocation(pp.k1.name.clone())
            .with_revocation_cut(cut);
        d.adopt(ctx);
    };
    let certifies = |d: &Device| {
        for key in [&pp.k2, &pp.k3] {
            d.certs.insert(key.certified_by(&root, 0, u64::MAX));
        }
    };
    let recovers = |d: &Device| {
        replaces(d);
        certifies(d);
    };
    let stands = async |d: &Device| {
        let heads = d.policy.policy_heads(p).await.unwrap();
        assert_eq!(heads, made.checkpoints);
        for v in [&v, &plain] {
            assert!(valid(&d.judge(v).await), "{:?}", d.judge(v).await);
        }
        let list = d.policy.authenticated_owner(&a).await;
        assert!(valid(&list), "{list:?}");
    };
    recovers(&held);
    // The list went with its key, and is fetched again for the rules that name it.
    assert!(!held.policy.takes_again(a.name()).await);
    held.take(std::slice::from_ref(&checkpoint)).await;
    assert!(held.policy.takes_again(a.name()).await);
    held.take(&[laptop.wire(a.name())]).await;
    assert!(!held.policy.takes_again(a.name()).await);
    stands(&held).await;
    // Where the rules that name it are held, it stays until their signer's new certificate is.
    let knows = Device::new(pp, &pp.alice).await;
    knows.take(&there).await;
    knows.take(std::slice::from_ref(&checkpoint)).await;
    replaces(&knows);
    assert!(knows.policy.policy_heads(p).await.unwrap().is_empty());
    certifies(&knows);
    stands(&knows).await;
    let certs = Arc::clone(&held.certs);
    let held = held.restart(certs).await;
    stands(&held).await;

    // Rules somebody made up, with the laptop's name on them; and rules that a thief signed on
    // the laptop itself after the loss, over those before.
    let thief = Pen::new(&Key::new("/o/admin/laptop/KEY/1", 99));
    let (made_up, made_up_w) = thief.pol(&folder, vec![], &body(&[&pp.bob])).await;
    let stolen = Pen::new(&pp.k1);
    let over = vec![rules.clone()];
    let (stolen, stolen_w) = stolen.pol(&folder, over, &body(&[&pp.bob])).await;
    let mut under = Vec::new();
    let mut wrong = vec![made_up_w, stolen_w];
    for rules in [&made_up, &stolen] {
        let (v, w) = bob.data(rules, &oid(&n("/bob"), "q"), b"q").await;
        under.push(v);
        wrong.push(w);
    }
    for (certified, rest_first) in [(true, false), (true, true), (false, false), (false, true)] {
        let late = match certified {
            // The laptop's old certificate is at hand, and nothing vouches for it.
            true => Device::new(pp, &pp.k3).await,
            false => {
                let keyring = Arc::new(ndn_security::Keyring::new());
                for root in pp.roots.values() {
                    keyring.adopt(Arc::new(context(root, 1))).unwrap();
                }
                let certs = Arc::new(ndn_security::CertCache::new());
                certs.insert(pp.bob.certified_by(pp.root_of(&pp.bob), 0, u64::MAX));
                let (ds, records) = (Arc::new(MemoryStore::new()), Arc::default());
                Device::with(&pp.k3, keyring, certs, ds, records, Vec::new()).await
            }
        };
        recovers(&late);
        // A copy of the rules with another signature.
        let mut broken = laptop.wire(rules.name()).to_vec();
        *broken.last_mut().unwrap() ^= 1;
        let broken = Bytes::from(broken);
        if !rest_first {
            late.take(std::slice::from_ref(&checkpoint)).await;
            if certified {
                let taken = late.admit(&broken).await;
                assert!(!matches!(taken, Ok(Admitted::Tombstoned(_))), "{taken:?}");
            }
        }
        for w in there.iter().chain(&wrong) {
            let _ = late.admit(w).await;
        }
        if rest_first {
            late.take(std::slice::from_ref(&checkpoint)).await;
        }
        stands(&late).await;
        for v in &under {
            assert!(matches!(late.judge(v).await, Verdict::Unproven { .. }));
        }
        // It lets nobody in and out, and stays what it is after a restart.
        let who = late.policy.members(p).await.unwrap().writers;
        assert_eq!(who, [n("/o"), n("/bob")]);
        let certs = Arc::clone(&late.certs);
        stands(&late.restart(certs).await).await;
    }

    // It ends no hold: the new context lists rules of the lost one, and they come in only
    // because others name them. Listed by this very copy, they are what the root vouches for.
    for this_copy in [false, true] {
        let late = Device::new(pp, &pp.k3).await;
        let at = match this_copy {
            true => full(&laptop.objects, &rules),
            false => rules.name().clone().append_implicit_digest([9; 32]),
        };
        let mut cut = ndn_security::RevocationCut::new(pp.k1.name.clone());
        cut.set_key_digest(pp.k1.digest());
        cut.readmit(at).unwrap();
        let ctx = context(&root, 2)
            .with_revocation(pp.k1.name.clone())
            .with_revocation_cut(cut);
        late.adopt(ctx);
        late.certs.insert(pp.k2.certified_by(&root, 0, u64::MAX));
        late.take(std::slice::from_ref(&checkpoint)).await;
        for w in &there {
            let _ = late.admit(w).await;
        }
        let holds = late.policy.on_hold(p).await.unwrap();
        assert_eq!(holds, !this_copy);
    }
}

#[tokio::test]
async fn pj10_scope_applies_to_data_kinds_only() {
    set_clock(1_000);
    let pp = people();
    let owner = Device::new(&pp, &pp.k2).await;
    let d = Device::new(&pp, &pp.k3).await;
    let photos = oid(&n("/o"), "photos");
    let mut b = body(&[&pp.bob]);
    b.scope = vec![photos.pid()];
    let (p, pv) = owner.create(&photos, b).await;
    let a = list(&owner, &p, &pv, Vec::new(), b"a").await;
    let k = packet(&owner, &pv, &a, 1).await;
    d.take(&[
        owner.wire(pv.name()),
        owner.wire(a.name()),
        owner.wire(k.name()),
    ])
    .await;
    assert!(!a.pid().has_prefix(&photos.pid()), "lid outside P_SCOPE");
    assert!(valid(&d.judge(&a).await), "acl outside scope");
    // Only acl and key are exempt: a cap version outside scope is refused 36.
    let cap = put(
        &owner,
        &pv,
        Some(oid(&n("/o"), "caps")),
        KIND_CAP,
        Vec::new(),
        Value::Plain(Bytes::from_static(b"c")),
    )
    .await;
    let _ = d.admit(&owner.wire(cap.name())).await;
    refused(&d.judge(&cap).await, AskOwner, 36);
    assert!(valid(&d.judge(&k).await), "key outside scope");
    let bob = Pen::new(&pp.bob);
    let (x, xw) = bob.data(&pv, &oid(&n("/bob"), "x"), b"x").await;
    d.take(&[xw]).await;
    refused(&d.judge(&x).await, AskOwner, 36);
}

#[tokio::test]
async fn pa58_lists_and_keep_in_merges() {
    let s = setup().await;
    let S { pp, owner, p, .. } = &s;
    let laptop = Device::new(pp, &pp.k1).await;
    laptop.take(&[s.pv_wire()]).await;
    let a1 = list(owner, p, &s.pv, Vec::new(), b"1").await;
    let a2 = list(owner, p, &s.pv, Vec::new(), b"2").await;
    let keep = |k, s, disposable| Keep {
        k,
        validity_s: s,
        disposable,
    };
    let mut b1 = listed(&[&pp.bob], Some(&a1));
    b1.keep = Some(keep(2, 600, true));
    let h1 = owner.change(p, b1).await;
    let mut b2 = listed(&[&pp.bob], Some(&a2));
    b2.keep = Some(keep(3, 300, false));
    let h2 = laptop.change(p, b2).await;
    owner.take(&[laptop.wire(h2.name())]).await;
    owner.fresh().await;
    // P2: not disposable, k the largest, s the smallest.
    let (parents, merged) = owner.policy.merge_base(p).await.unwrap();
    assert_eq!(parents.len(), 2);
    assert_eq!(merged.keep, Some(keep(3, 300, false)));
    // P1: the heads name different lists; neither supersedes the other.
    let claim = owner.claim(&p.pid).await;
    for acl in [Some(&a1), Some(&a2), None] {
        let mut b = merged.clone();
        b.acl = acl.map(|a| a.name().clone());
        let e = owner.policy.change(&claim, p, b).await.unwrap_err();
        assert!(is(&e, FixRequest, 49), "{e:?}");
    }
    // A list version naming both as parents supersedes them.
    let a3 = list(owner, p, &h1, vec![a1.clone(), a2.clone()], b"3").await;
    let mut b = merged.clone();
    b.acl = Some(a3.name().clone());
    let m = owner.change(p, b).await;
    assert_eq!(owner.policy.policy_heads(p).await.unwrap(), vec![m.clone()]);
    // A head without a list counts as different.
    let h3 = laptop.change(p, body(&[&pp.bob])).await;
    owner.take(&[laptop.wire(h3.name())]).await;
    owner.fresh().await;
    let (_, merged) = owner.policy.merge_base(p).await.unwrap();
    let e = owner.policy.change(&claim, p, merged).await.unwrap_err();
    assert!(is(&e, FixRequest, 49), "{e:?}");
    // ratify over disagreeing sources: Ok, the first source's list, the others reported.
    let root = Device::new(pp, &pp.o_root).await;
    let f = |v: &VersionName| {
        [&s.owner, &laptop]
            .iter()
            .find_map(|d| d.objects.store().fetch(v.name()).ok().flatten())
            .unwrap()
    };
    root.take(&[s.pv_wire(), f(&h1), f(&h2), f(&m), f(&h3)])
        .await;
    set_clock(5_000);
    root.mark(&pp.k1, 4_000);
    let claim = root.claim(&p.pid).await;
    let r = root
        .policy
        .ratify(
            &claim,
            p,
            &[(
                pp.k1.digest(),
                RecordBound {
                    held_before_ms: Some(4_000),
                },
            )],
        )
        .await
        .unwrap();
    assert_eq!(r.checkpoints.len(), 1);
    let cb = root.policy.body(&r.checkpoints[0]).await.unwrap();
    assert_eq!(cb.acl, Some(a3.name().clone()), "the first source's list");
    assert!(
        r.not_adopted.iter().any(|x| x.version == *h3.name()),
        "{:?}",
        r.not_adopted
    );
    // P2 in the checkpoint: m (k 3, s 300, kept) and h3 (absent: k 1, s 600).
    assert_eq!(cb.keep, Some(keep(3, 300, false)));
}

/// pa59 under `caps`: a key-packet flood by a revoked key, the separate caps, the `acl`
/// bodies A4 keeps on another person's device, the root's run bodies and `P_ACL` in `pol`
/// tombstones.
async fn a4_extended(caps: Caps) {
    let s = setup().await;
    let S { pp, owner, p, .. } = &s;
    // 70,000 key versions against the 65,536 cap, scaled to `caps`.
    let flood = (caps.tombs_per_key * 70_000).div_ceil(65_536) as u32;
    let laptop = Device::new(pp, &pp.k1).await;
    laptop.take(&[s.pv_wire()]).await;
    // Before the revocation: K1 signs a list version (pre-bound), a packet and pk naming it.
    let ak = list(&laptop, p, &s.pv, Vec::new(), b"k").await;
    let kp = packet(&laptop, &s.pv, &ak, 1).await;
    let pk = laptop.change(p, listed(&[&pp.bob], Some(&ak))).await;
    let d = &Device::new(pp, &pp.alice).await;
    let early = [
        s.pv_wire(),
        laptop.wire(ak.name()),
        laptop.wire(kp.name()),
        laptop.wire(pk.name()),
    ];
    d.take(&early).await;
    let root = Device::new(pp, &pp.o_root).await;
    for dev in [d, &root] {
        dev.policy.set_caps(caps);
    }
    root.take(&early).await;
    set_clock(5_000);
    for dev in [d, &root] {
        dev.mark(&pp.k1, 4_000);
    }
    let ctx = std::sync::Arc::new(revoking(&pp.o_root, 2, &pp.k1, &[]));
    d.adopt(ctx.clone());
    d.policy.refresh().await.unwrap();
    // The pre-bound acl keeps its body; the packet and pk are tombstones.
    assert!(valid(&d.policy.authenticated_owner(&ak).await));
    assert!(matches!(
        d.policy.authenticated_owner(&kp).await,
        Verdict::Unproven { .. }
    ));
    assert_eq!(d.policy.tombstones_of(&pp.k1.digest(), KIND_KEY), 1);
    assert_eq!(d.policy.tombstones_of(&pp.k1.digest(), KIND_POL), 1);
    // The root keeps K1's acl and key bodies until its run is done: past `ratify` (RK4
    // copies the key packets), until `reissued`.
    root.policy.refresh().await.unwrap();
    assert!(valid(&root.policy.authenticated_owner(&kp).await));
    let claim = root.claim(&p.pid).await;
    let bound = RecordBound {
        held_before_ms: Some(4_000),
    };
    let run = [(pp.k1.digest(), bound)];
    let made = root.policy.ratify(&claim, p, &run).await.unwrap();
    assert!(
        root.policy
            .recorded_kind(&pp.k1.digest(), RecordBound::default(), KIND_KEY)
            .contains(kp.name())
    );
    assert!(
        valid(&root.policy.authenticated_owner(&kp).await),
        "after ratify the root still holds K1's key body"
    );
    root.policy.reissued(&[pp.k1.digest()]).unwrap();
    assert!(matches!(
        root.policy.authenticated_owner(&kp).await,
        Verdict::Unproven { .. }
    ));
    // A thief's key-packet flood with K1 fills the key cap only.
    let thief = Pen::new(&pp.k1);
    let ao = Oid {
        root: lid(p).root,
        readable: Vec::new(),
    };
    for i in 0..flood {
        let mut r = vec![0u8; 32];
        r[..4].copy_from_slice(&i.to_be_bytes());
        let oid = Oid {
            root: ao.root,
            readable: vec![
                NameComponent::generic(Bytes::from(r)),
                NameComponent::generic(Bytes::from(vec![2; 16])),
            ],
        };
        let (_, w) = thief.put(&s.pv, &oid, KIND_KEY, Vec::new(), 1, b"w").await;
        let a = d.admit(&w).await.unwrap();
        assert!(
            matches!(a, Admitted::Tombstoned(_) | Admitted::Verified(_)),
            "{a:?}"
        );
    }
    assert_eq!(
        d.policy.tombstones_of(&pp.k1.digest(), KIND_KEY),
        caps.tombs_per_key
    );
    // A K1 pol version after the flood is still a tombstone, and keeps its P_ACL.
    let (pt, ptw) = thief
        .pol(
            &oid(&n("/o"), "photos"),
            vec![s.pv.clone()],
            &listed(&[&pp.bob], Some(&ak)),
        )
        .await;
    assert!(matches!(d.admit(&ptw).await, Ok(Admitted::Tombstoned(_))));
    // Nor does the root keep it whole, now that its run is done.
    assert!(matches!(
        root.admit(&ptw).await,
        Ok(Admitted::Tombstoned(_))
    ));
    assert_eq!(d.policy.tombstones_of(&pp.k1.digest(), KIND_POL), 2);
    assert_eq!(d.policy.st().vers[pt.name()].acl.as_ref(), Some(ak.name()));
    let (x, xw) = sealed(&s.bob, &pk, ak.name()).await;
    d.take(&[xw, root.wire(made.checkpoints[0].name())]).await;
    assert!(valid(&d.judge(&x).await), "J1 reads pk's tombstone");
    // A late joiner: the K1 acl arrives first (a tombstone), then an in-force packet
    // naming it (re-signed by K2), then the acl again: its body is kept.
    let late = Device::new(pp, &pp.k3).await;
    late.adopt(ctx);
    late.take(&[s.pv_wire()]).await;
    assert!(matches!(
        late.admit(&laptop.wire(ak.name())).await,
        Ok(Admitted::Tombstoned(_))
    ));
    assert!(matches!(
        late.policy.authenticated_owner(&ak).await,
        Verdict::Unproven { .. }
    ));
    let rk = packet(owner, &s.pv, &ak, 3).await;
    late.take(&[owner.wire(rk.name())]).await;
    assert!(valid(&late.judge(&rk).await));
    assert!(matches!(
        late.admit(&laptop.wire(ak.name())).await,
        Ok(Admitted::Stored(_))
    ));
    assert!(valid(&late.policy.authenticated_owner(&ak).await));
}

#[tokio::test]
async fn pa59_a4_extended_to_acl_and_key() {
    a4_extended(Caps {
        tombs_per_key: 64,
        verified_per_key: 16,
        ..Caps::DEFAULT
    })
    .await;
}

/// pa59 at the spec's caps (70,000 key versions against 65,536): release mode only. Run
/// with `cargo test --release -p ndn-policy --lib -- --ignored default_caps`.
#[tokio::test]
#[ignore = "release mode at Caps::DEFAULT: cargo test --release -p ndn-policy --lib -- --ignored default_caps"]
async fn pa59_at_default_caps() {
    a4_extended(Caps::DEFAULT).await;
}

/// pa61, A4: whether a revoked key's list version keeps its body is read from what is in
/// force once the revocation is held and from the key's signed cut, never from whether the
/// policy's authority was looked at between the last admission and the revocation (`settled`).
#[tokio::test]
async fn pa61_what_keeps_a_revoked_key_s_list_is_the_same_in_every_order() {
    let s = setup().await;
    let S { pp, owner, p, .. } = &s;
    let laptop = Device::new(pp, &pp.k1).await;
    laptop.take(&[s.pv_wire()]).await;
    let ak = list(&laptop, p, &s.pv, Vec::new(), b"k").await;
    let akw = laptop.wire(ak.name());
    let pk = laptop.change(p, listed(&[&pp.bob], Some(&ak))).await;
    owner.take(std::slice::from_ref(&akw)).await;
    let h = owner.change(p, listed(&[&pp.bob], Some(&ak))).await;
    let unlisted = std::sync::Arc::new(revoking(&pp.o_root, 2, &pp.k1, &[]));
    let cut_lists = std::sync::Arc::new(revoking(
        &pp.o_root,
        2,
        &pp.k1,
        &[full(&laptop.objects, &ak)],
    ));
    // The policy version naming the list, the revocation, whether the body stays.
    let cases = [
        (
            "an in-force version names it",
            owner.wire(h.name()),
            &unlisted,
            true,
        ),
        (
            "only the revoked key's own version names it",
            laptop.wire(pk.name()),
            &unlisted,
            false,
        ),
        (
            "the key's cut lists it",
            laptop.wire(pk.name()),
            &cut_lists,
            true,
        ),
    ];
    for (why, naming, ctx, kept) in cases {
        for settled in [false, true] {
            let d = Device::new(pp, &pp.k3).await;
            d.take(&[s.pv_wire(), akw.clone(), naming.clone()]).await;
            if settled {
                d.policy.policy_heads(p).await.unwrap();
            }
            d.adopt(ctx.clone());
            let v = d.policy.authenticated_owner(&ak).await;
            assert_eq!(valid(&v), kept, "{why}, settled {settled}: {v:?}");
            assert!(!valid(&d.judge(&ak).await), "{why}: never in force");
        }
    }
    // A late joiner keeps a listed copy before anything in force names it.
    let late = Device::new(pp, &pp.k3).await;
    late.adopt(cut_lists);
    late.take(&[s.pv_wire()]).await;
    assert!(matches!(late.admit(&akw).await, Ok(Admitted::Stored(_))));
    assert!(valid(&late.policy.authenticated_owner(&ak).await));
    refused(&late.judge(&ak).await, AskOwner, 38);
}

/// pa58, P1: a merge whose parents name `A′` and another list `B` passes with `P_ACL` = `A′`
/// when `A′` supersedes `B` (a list supersedes itself; RK5's second round); a parent
/// without a list still counts as different, so `A′` must then be reached too.
#[test]
fn pa58_a_list_supersedes_itself() {
    use crate::lineage::{supersedes, to_reach};
    let (a, b) = (n("/o/a"), n("/o/b"));
    let parents = |x: &Name| (*x == a).then(|| vec![b.clone()]);
    let both: std::collections::BTreeSet<Option<&Name>> =
        [Some(&a), Some(&b)].into_iter().collect();
    assert!(supersedes(&a, &to_reach(&a, &both), parents));
    let missing: std::collections::BTreeSet<Option<&Name>> = [None, Some(&a)].into_iter().collect();
    assert!(!supersedes(&a, &to_reach(&a, &missing), parents));
}

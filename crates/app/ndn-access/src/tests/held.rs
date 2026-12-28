//! ah1–ah3: hold proofs and retention (HP1–HP6).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_object::{HeldAsk, KeepPolicy, Value, VersionName, envelope, held_answer, held_ask};
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::{Data, Interest, Name, NameComponent};
use ndn_policy::{Keep, PolicyBody, PolicyId};
use ndn_refusal::{NextStep, Refused};
use ndn_security::{Certificate, Ed25519Signer};
use ndn_signer::{LocalSigner, PacketSigner};

use super::assert_reason;
use super::world::*;
use crate::HoldProof;
use crate::held::rank;
use crate::wire::{AskName, NONCE_LEN, decode_held, encode_held};

/// A device Name from its key Name (`…/KEY/<i>` dropped).
fn device_name(key: &Name) -> Name {
    let c = key.components();
    Name::from_components(c[..c.len() - 2].iter().cloned())
}

fn dev(d: &Dev) -> Name {
    device_name(&d.spec.key.name)
}

/// `len` octets that differ per `seed`.
fn payload(seed: u16, len: usize) -> Value {
    let s = seed.to_be_bytes();
    Value::Plain(Bytes::from(
        (0..len)
            .map(|i| (i as u8) ^ s[0] ^ s[1].rotate_left((i % 7) as u32))
            .collect::<Vec<u8>>(),
    ))
}

/// `v`'s object prefix and payload digest.
fn facts(d: &Dev, v: &VersionName) -> (Name, [u8; 32]) {
    let env = envelope(&d.wire(v.name())).unwrap();
    (v.object_prefix(), env.blob.expect("a payload in pieces").1)
}

/// `asker` proves `holder` holds `v`'s payload.
async fn prove(asker: &Dev, holder: &Dev, v: &VersionName) -> Result<HoldProof, Refused> {
    let (ask, pending) = asker.access.ask(v, &dev(holder)).await?;
    let answer = holder
        .access
        .answer(&ask, 1)
        .await?
        .expect("a holder answers a holder");
    asker.access.accept(pending, &answer).await
}

/// A policy of `d`'s person with `writers` and `keep`.
async fn create_keep(
    d: &Dev,
    id: &str,
    writers: &[Name],
    keep: Option<Keep>,
) -> (PolicyId, VersionName) {
    let o = oid(d.person(), id);
    let claim = d.claim(&o.pid()).await;
    let mut w = writers.to_vec();
    w.sort();
    w.dedup();
    let body = PolicyBody {
        scope: vec![Name::root()],
        writers: w,
        keep,
        ..PolicyBody::default()
    };
    let p = d.policy.create(&claim, o, body).await.unwrap();
    let v = d.policy.policy_heads(&p).await.unwrap()[0].clone();
    (p, v)
}

/// One handler on `/<D>/32=held` answers a hold proof's ask and a held-copy ask, each by its
/// shape, and neither parses as the other.
#[tokio::test]
async fn no2_one_handler_answers_proofs_and_copies() {
    let w = World::new().await;
    let al = w.device("alice", "laptop").await;
    let (_, pv) = al.create("photos", &[w.ns("bob")]).await;
    let doc = oid(al.person(), "doc");
    let v = al
        .put(&pv, Some(doc), vec![], payload(1, 10_000))
        .await
        .unwrap();
    let bl = w.device("bob", "laptop").await;
    bl.take(&al, &w.ns("alice")).await;
    let holder = dev(&bl);
    let handle = async |ask: &Bytes| -> Option<Bytes> {
        let i = Interest::decode(ask.clone()).unwrap();
        match held_ask(&holder, &i)? {
            HeldAsk::Copy { .. } => held_answer(bl.objects.store(), &i),
            HeldAsk::Proof => bl.access.answer(ask, 1).await.unwrap(),
        }
    };

    let (ask, pending) = al.access.ask(&v, &holder).await.unwrap();
    let answer = handle(&ask).await.expect("a proof");
    al.access.accept(pending, &answer).await.unwrap();

    let name = [
        NameComponent::keyword(Bytes::from_static(b"held")),
        NameComponent::generic(Bytes::from_static(&[9; 8])),
        NameComponent::generic(v.name().encode_to_tlv()),
    ]
    .into_iter()
    .fold(holder.clone(), Name::append_component);
    assert!(AskName::parse(&name).is_err(), "no proof's ask");
    let copy = handle(&InterestBuilder::new(name.clone()).build())
        .await
        .expect("a copy");
    let copy = Data::decode(copy).unwrap();
    assert_eq!(*copy.name, name);
    assert_eq!(*copy.content().unwrap(), al.wire(v.name()));
}

#[tokio::test]
async fn ah1_answer_and_accept() {
    let mut w = World::new().await;
    let al = w.device("alice", "laptop").await;
    let (_, pv) = al
        .create("photos", &[w.ns("bob"), w.ns("carol"), w.ns("dave")])
        .await;
    let doc = oid(al.person(), "doc");
    let v = al
        .put(&pv, Some(doc.clone()), vec![], payload(1, 10_000))
        .await
        .unwrap();
    let (prefix, digest) = facts(&al, &v);
    let bl = w.device("bob", "laptop").await;
    let cd = w.device("carol", "d").await;
    let md = w.device("mallory", "d").await;
    for d in [&bl, &cd, &md] {
        d.take(&al, &w.ns("alice")).await;
    }

    // Answer and accept.
    let t0 = clock();
    let proof = prove(&al, &bl, &v).await.unwrap();
    assert_eq!(
        proof,
        HoldProof {
            prefix: prefix.clone(),
            payload: digest,
            holder: dev(&bl),
            person: w.ns("bob"),
            until_ms: t0 + 600_000,
        }
    );

    // Another Name: the answer to another ask.
    let (ask1, _) = al.access.ask(&v, &dev(&bl)).await.unwrap();
    let ans1 = bl.access.answer(&ask1, 1).await.unwrap().unwrap();
    let (_, p2) = al.access.ask(&v, &dev(&bl)).await.unwrap();
    assert_reason(
        al.access.accept(p2.clone(), &ans1).await,
        NextStep::FixRequest,
        66,
    );

    // A wrong nonce: the ask's Name, signed by the holder, with HELD for another nonce.
    let held1 = decode_held(Data::decode(ans1).unwrap().content().unwrap()).unwrap();
    let forged = LocalSigner::new(Arc::new(bl.spec.key.signer()))
        .sign(DataBuilder::new(p2.name().clone(), &encode_held(&held1)).freshness(Duration::ZERO))
        .await
        .unwrap();
    assert_reason(
        al.access.accept(p2, &forged).await,
        NextStep::FixRequest,
        66,
    );

    // A non-holder signer: mallory holds a copy and answers, but is no holder.
    let (askm, pm) = al.access.ask(&v, &dev(&md)).await.unwrap();
    let ansm = md
        .access
        .answer(&askm, 1)
        .await
        .unwrap()
        .expect("she answers");
    assert_reason(al.access.accept(pm, &ansm).await, NextStep::FixRequest, 66);

    // A holder with only some pieces gives no answer.
    let dd = w.device("dave", "d").await;
    let names = al.objects.store().held(&w.ns("alice"));
    let piece = names
        .iter()
        .find(|n| n.has_prefix(&prefix) && !is_version(n))
        .cloned()
        .expect("a piece");
    let some: Vec<Name> = names.into_iter().filter(|n| *n != piece).collect();
    assert!(dd.sync_names(&al, &some).await.is_empty());
    assert!(dd.holds(v.name()));
    let (askd, _) = al.access.ask(&v, &dev(&dd)).await.unwrap();
    assert!(dd.access.answer(&askd, 1).await.unwrap().is_none());

    // An answer older than T.
    let (ask3, p3) = al.access.ask(&v, &dev(&bl)).await.unwrap();
    let ans3 = bl.access.answer(&ask3, 1).await.unwrap().unwrap();
    set_clock(clock() + 600_001);
    assert_reason(al.access.accept(p3, &ans3).await, NextStep::RetryLater, 64);

    // A revoked holder's earlier proof is dropped at forget.
    prove(&al, &bl, &v).await.unwrap();
    prove(&al, &cd, &v).await.unwrap();
    al.put(&pv, Some(doc), vec![v.clone()], payload(2, 10_000))
        .await
        .unwrap();
    al.objects.store().set_retention(KeepPolicy::Heads).unwrap();
    let ctx = w.revoke_device("carol", "d", &[], |_| {});
    al.adopt(&ctx);
    al.refresh().await;
    let _ = al.access.forget(&v).await;
    let left = al.access.proofs_of(&prefix, &digest);
    assert!(left.iter().all(|p| p.person != w.ns("carol")), "{left:?}");
    assert!(left.iter().any(|p| p.person == w.ns("bob")), "{left:?}");
}

#[tokio::test]
async fn ah2_forget() {
    let w = World::new().await;
    let al = w.device("alice", "laptop").await;
    let writers: Vec<Name> = ["bob", "carol", "dave", "mallory"]
        .iter()
        .map(|p| w.ns(p))
        .collect();
    let keep2 = Keep {
        k: 2,
        validity_s: 600,
        disposable: false,
    };
    let (p, pv) = create_keep(&al, "photos", &writers, Some(keep2)).await;
    let put = |id: &str, parents: Vec<VersionName>, v: Value| {
        let o = oid(al.person(), id);
        let pv = pv.clone();
        let al = &al;
        async move {
            let v = al.put(&pv, Some(o), parents, v).await.unwrap();
            al.refresh().await;
            v
        }
    };

    // 69: retention is not Heads.
    let va = put("a", vec![], payload(10, 9_000)).await;
    let vb = put("a", vec![va.clone()], payload(11, 9_000)).await;
    assert_reason(al.access.forget(&va).await, NextStep::FixRequest, 69);
    al.objects.store().set_retention(KeepPolicy::Heads).unwrap();
    // 69: a head.
    assert_reason(al.access.forget(&vb).await, NextStep::FixRequest, 69);
    // 69: an inline value.
    let s1 = put("small", vec![], Value::Plain(Bytes::from_static(b"inline"))).await;
    put(
        "small",
        vec![s1.clone()],
        Value::Plain(Bytes::from_static(b"next")),
    )
    .await;
    assert_reason(al.access.forget(&s1).await, NextStep::FixRequest, 69);
    // 69: not a data kind.
    assert_reason(al.access.forget(&pv).await, NextStep::FixRequest, 69);
    // 69: a revert: a head carries the candidate's payload again.
    let r1 = put("rev", vec![], payload(20, 9_000)).await;
    let r2 = put("rev", vec![r1.clone()], payload(21, 9_000)).await;
    put("rev", vec![r2.clone()], payload(20, 9_000)).await;
    assert_reason(al.access.forget(&r1).await, NextStep::FixRequest, 69);
    // r2's payload no head carries: allowed, then short of proofs.
    assert_reason(al.access.forget(&r2).await, NextStep::RetryLater, 64);
    // 69: a head past the 256 `all` cap carries the payload.
    for i in 0..300u32 {
        put(
            "many",
            vec![],
            Value::Plain(Bytes::from(i.to_be_bytes().to_vec())),
        )
        .await;
    }
    let many = oid(al.person(), "many").pid();
    let mut past = None;
    for j in 0..64u16 {
        let h = put("many", vec![], payload(3000 + j, 9_000)).await;
        let heads = al.policy.heads(&p, &many).await.unwrap();
        assert_eq!(heads.all.len(), 256);
        if !heads.all.contains(&h) {
            past = Some(j);
            break;
        }
    }
    let j = past.expect("a head past the cap");
    let c1 = put("many", vec![], payload(3000 + j, 9_000)).await;
    put("many", vec![c1.clone()], payload(31, 9_000)).await;
    assert_reason(al.access.forget(&c1).await, NextStep::FixRequest, 69);

    // The rank rule's payload: one where mallory's device ranks lowest and the top device is
    // neither bob's nor mallory's.
    let keys: Vec<(String, Name)> = [
        ("alice", "laptop"),
        ("bob", "laptop"),
        ("bob", "phone"),
        ("carol", "d"),
        ("dave", "d"),
        ("mallory", "d"),
    ]
    .iter()
    .map(|(p, d)| (p.to_string(), device_name(&w.p(p).device(d).name)))
    .collect();
    let mut chosen = None;
    for i in 0..256u16 {
        let id = format!("rank{i}");
        let v = put(&id, vec![], payload(1000 + i, 9_000)).await;
        let (prefix, digest) = facts(&al, &v);
        let mut ranked: Vec<(&String, [u8; 32])> = keys
            .iter()
            .map(|(p, d)| (p, rank(d, &prefix, &digest)))
            .collect();
        ranked.sort_by_key(|(_, r)| *r);
        let top = ranked.last().unwrap().0;
        if ranked[0].0 == "mallory" && top != "bob" {
            chosen = Some((id, i, v));
            break;
        }
    }
    let (id, i, v) = chosen.expect("a payload ranking mallory lowest");
    put(&id, vec![v.clone()], payload(5000 + i, 9_000)).await;
    let (prefix, digest) = facts(&al, &v);

    // `forgettable` lists exactly what HP5's first conditions allow.
    let listed: BTreeSet<VersionName> = al
        .access
        .forgettable(&p)
        .await
        .unwrap()
        .into_iter()
        .collect();
    let want: BTreeSet<VersionName> = [va.clone(), r2.clone(), v.clone()].into_iter().collect();
    assert_eq!(listed, want);

    // (b) a disposable policy forgets with no proof.
    let (_, dpv) = create_keep(
        &al,
        "scratch",
        &[],
        Some(Keep {
            k: 1,
            validity_s: 600,
            disposable: true,
        }),
    )
    .await;
    let d1 = al
        .put(
            &dpv,
            Some(oid(al.person(), "tmp")),
            vec![],
            payload(40, 9_000),
        )
        .await
        .unwrap();
    al.put(
        &dpv,
        Some(oid(al.person(), "tmp")),
        vec![d1.clone()],
        payload(41, 9_000),
    )
    .await
    .unwrap();
    al.refresh().await;
    assert!(al.objects.value(&d1, None).await.is_ok());
    al.access.forget(&d1).await.unwrap();
    assert!(al.objects.value(&d1, None).await.is_err());
    assert!(al.holds(d1.name()), "the envelope stays");

    // (a) the rank rule with k = 2.
    let bl = w.device("bob", "laptop").await;
    let bp = w.device("bob", "phone").await;
    let cd = w.device("carol", "d").await;
    let dd = w.device("dave", "d").await;
    let md = w.device("mallory", "d").await;
    let all: Vec<(&str, &Dev)> = vec![
        ("alice", &al),
        ("bob", &bl),
        ("bob", &bp),
        ("carol", &cd),
        ("dave", &dd),
        ("mallory", &md),
    ];
    for (_, d) in &all[1..] {
        d.take(&al, &w.ns("alice")).await;
        d.objects.store().set_retention(KeepPolicy::Heads).unwrap();
    }
    let r = |d: &Dev| rank(&dev(d), &prefix, &digest);
    let honest: Vec<(&str, &Dev)> = all[..5].to_vec();
    let top = *honest.iter().max_by_key(|(_, d)| r(d)).unwrap();
    assert_ne!(top.0, "bob");

    // One person's devices count once, and a person's own devices never count.
    prove(top.1, &bl, &v).await.unwrap();
    prove(top.1, &bp, &v).await.unwrap();
    assert_reason(top.1.access.forget(&v).await, NextStep::RetryLater, 64);
    prove(&bl, &bp, &v).await.unwrap();
    assert_reason(bl.access.forget(&v).await, NextStep::RetryLater, 64);

    // Every honest device proves every other holder device.
    for (_, x) in &honest {
        for (_, y) in &all {
            if dev(x) != dev(y) {
                prove(x, y, &v).await.unwrap();
            }
        }
    }
    // A person's rank is its lowest device's. A device forgets iff at least k = 2 other
    // persons rank below it: the lowest honest person's lowest device (second-lowest holder,
    // after mallory) keeps the payload, and so does mallory's.
    let person_rank = |p: &str| {
        all.iter()
            .filter(|(q, _)| *q == p)
            .map(|(_, d)| r(d))
            .min()
            .unwrap()
    };
    let persons = ["alice", "bob", "carol", "dave", "mallory"];
    let lowest_honest = *honest.iter().min_by_key(|(_, d)| r(d)).unwrap();
    let mut forgot = 0;
    for (p, x) in &honest {
        let below = persons
            .iter()
            .filter(|q| *q != p && person_rank(q) < r(x))
            .count();
        let got = x.access.forget(&v).await;
        if below < 2 {
            assert_reason(got, NextStep::RetryLater, 64);
            assert!(x.objects.value(&v, None).await.is_ok(), "{p} keeps it");
        } else {
            got.unwrap_or_else(|e| panic!("{p} should forget: {}", e.why));
            assert!(x.objects.value(&v, None).await.is_err(), "{p} forgot it");
            forgot += 1;
        }
        if dev(x) == dev(lowest_honest.1) {
            assert_eq!(
                below, 1,
                "only mallory ranks below the lowest honest device"
            );
        }
    }
    assert!(forgot >= 1);
    assert!(md.objects.value(&v, None).await.is_ok());
}

#[tokio::test]
async fn ah3_ask_budget() {
    let w = World::new().await;
    let al = w.device("alice", "laptop").await;
    let (_, pv) = al.create("photos", &[w.ns("bob")]).await;
    let v = al
        .put(
            &pv,
            Some(oid(al.person(), "doc")),
            vec![],
            payload(1, 9_000),
        )
        .await
        .unwrap();
    let bl = w.device("bob", "laptop").await;
    let md = w.device("mallory", "d").await;
    bl.take(&al, &w.ns("alice")).await;
    md.take(&al, &w.ns("alice")).await;

    // An asker that is not a holder gets no answer.
    let (ask, _) = md.access.ask(&v, &dev(&bl)).await.unwrap();
    assert!(bl.access.answer(&ask, 1).await.unwrap().is_none());

    // 64 asks a minute from one key are answered; the 65th does no holder evaluation.
    let count = || {
        bl.access
            .held
            .judged
            .load(std::sync::atomic::Ordering::SeqCst)
    };
    let before = count();
    for _ in 0..64 {
        let (ask, _) = al.access.ask(&v, &dev(&bl)).await.unwrap();
        assert!(bl.access.answer(&ask, 2).await.unwrap().is_some());
    }
    assert_eq!(count(), before + 64);
    let (ask, _) = al.access.ask(&v, &dev(&bl)).await.unwrap();
    assert!(bl.access.answer(&ask, 2).await.unwrap().is_none());
    assert_eq!(count(), before + 64);
    // The next minute answers again.
    set_clock(clock() + 60_000);
    let (ask, _) = al.access.ask(&v, &dev(&bl)).await.unwrap();
    assert!(bl.access.answer(&ask, 2).await.unwrap().is_some());

    // 256 asks a minute per face, whatever keys they claim: the 257th, though from a key
    // with budget left, gets no answer there; another face still answers it.
    for i in 0..256u32 {
        let key: ndn_packet::Name = format!("/junk{i}/KEY/1").parse().unwrap();
        let junk = Ed25519Signer::from_seed(&[1u8; 32], key);
        let ask = ask_signed(junk, &bl, &v, i as u8).await;
        assert!(bl.access.answer(&ask, 9).await.unwrap().is_none());
    }
    let (ask, _) = al.access.ask(&v, &dev(&bl)).await.unwrap();
    assert!(bl.access.answer(&ask, 9).await.unwrap().is_none());
    assert!(bl.access.answer(&ask, 10).await.unwrap().is_some());
}

/// An ask for `v` to `holder`, signed by `signer` (whatever its certificate).
async fn ask_signed(signer: Ed25519Signer, holder: &Dev, v: &VersionName, nonce: u8) -> Bytes {
    let a = AskName {
        holder: dev(holder),
        version: v.clone(),
        nonce: [nonce; NONCE_LEN],
    };
    LocalSigner::new(Arc::new(signer))
        .sign_interest(
            InterestBuilder::new(a.name())
                .must_be_fresh()
                .lifetime(Duration::from_secs(4)),
        )
        .await
        .unwrap()
}

/// HP3 over F1: an ask signed by a key whose certificate is self-signed and held only
/// unverified, under a holder's namespace, is not authenticated and gets no answer; a
/// certified asker still does.
#[tokio::test]
async fn ah4_ask_by_an_unvouched_certificate() {
    let w = World::new().await;
    let al = w.device("alice", "laptop").await;
    let (_, pv) = al.create("photos", &[w.ns("bob")]).await;
    let v = al
        .put(
            &pv,
            Some(oid(al.person(), "doc")),
            vec![],
            payload(1, 9_000),
        )
        .await
        .unwrap();
    let bl = w.device("bob", "laptop").await;
    bl.take(&al, &w.ns("alice")).await;

    let k = n("/alice/admin/x/KEY/9");
    let mallory = Ed25519Signer::from_seed(&[9u8; 32], k.clone());
    let cert = ndn_security::encode_cert_data(
        &k.clone().append("self").append_version(1),
        &mallory.public_key_bytes(),
        &mallory,
        0,
        u64::MAX,
    )
    .await
    .unwrap();
    let cert = Certificate::decode(&Data::decode(cert).unwrap()).unwrap();
    assert!(bl.validator.cert_cache().insert_unverified(cert));
    let ask = ask_signed(mallory, &bl, &v, 7).await;
    assert!(bl.policy.authenticate_packet(&ask).await.is_err());
    assert!(bl.access.answer(&ask, 1).await.unwrap().is_none());

    let (ask, _) = al.access.ask(&v, &dev(&bl)).await.unwrap();
    let s = bl.policy.authenticate_packet(&ask).await.unwrap();
    assert_eq!(s.person, w.ns("alice"));
    assert!(bl.access.answer(&ask, 1).await.unwrap().is_some());
}

/// HP3 over F5: a stranger's junk on one face claiming alice's key does not spend the
/// budget of her asks on another face.
#[tokio::test]
async fn ah5_key_budget_per_face() {
    let w = World::new().await;
    let al = w.device("alice", "laptop").await;
    let (_, pv) = al.create("photos", &[w.ns("bob")]).await;
    let v = al
        .put(
            &pv,
            Some(oid(al.person(), "doc")),
            vec![],
            payload(1, 9_000),
        )
        .await
        .unwrap();
    let bl = w.device("bob", "laptop").await;
    bl.take(&al, &w.ns("alice")).await;
    for i in 0..64u8 {
        let junk = Ed25519Signer::from_seed(&[1u8; 32], al.spec.key.name.clone());
        let ask = ask_signed(junk, &bl, &v, i).await;
        assert!(bl.access.answer(&ask, 1).await.unwrap().is_none());
    }
    let (ask, _) = al.access.ask(&v, &dev(&bl)).await.unwrap();
    assert!(bl.access.answer(&ask, 2).await.unwrap().is_some());
}

/// A list that doesn't open here is tried again only once something came that may open it.
#[tokio::test]
async fn ah6_a_list_that_does_not_open_is_not_tried_at_each_look() {
    let w = World::new().await;
    let al = w.device("alice", "laptop").await;
    let (p, _) = al.create("photos", &[]).await;
    let list = |of: &[Name]| readers(of);
    al.access
        .create_list(&p, list(&[w.ns("bob")]))
        .await
        .unwrap();
    let cd = w.device("carol", "d").await;
    cd.take(&al, &w.ns("alice")).await;
    let opens = || {
        let n = &cd.access.held.evaluations;
        n.load(std::sync::atomic::Ordering::SeqCst)
    };
    assert!(cd.access.agreed(&p).await.unwrap().is_empty());
    let tried = opens();
    for _ in 0..3 {
        assert!(cd.access.agreed(&p).await.unwrap().is_empty());
    }
    assert_eq!(opens(), tried, "nothing came");
    al.access
        .change_list(&p, list(&[w.ns("bob"), w.ns("carol")]))
        .await
        .unwrap();
    cd.take(&al, &w.ns("alice")).await;
    assert_eq!(cd.access.agreed(&p).await.unwrap().len(), 2);
}

/// HP1/HP3 over F6: the holder persons are memoised per policy heads and the payload held
/// whole per (prefix, digest); a list change and a forget invalidate them.
#[tokio::test]
async fn ah6_holders_and_payload_memoised() {
    let w = World::new().await;
    let al = w.device("alice", "laptop").await;
    let (p, pv) = al.create("photos", &[]).await;
    al.access
        .create_list(&p, readers(&[w.ns("bob"), w.ns("carol")]))
        .await
        .unwrap();
    let v = al
        .put(
            &pv,
            Some(oid(al.person(), "doc")),
            vec![],
            payload(1, 9_000),
        )
        .await
        .unwrap();
    let bl = w.device("bob", "laptop").await;
    let cd = w.device("carol", "d").await;
    bl.take(&al, &w.ns("alice")).await;
    cd.take(&al, &w.ns("alice")).await;
    let opens = || {
        bl.access
            .held
            .evaluations
            .load(std::sync::atomic::Ordering::SeqCst)
    };
    let reads = || {
        bl.access
            .held
            .wholes
            .load(std::sync::atomic::Ordering::SeqCst)
    };

    let (ask, _) = cd.access.ask(&v, &dev(&bl)).await.unwrap();
    assert!(bl.access.answer(&ask, 1).await.unwrap().is_some());
    let (o1, r1) = (opens(), reads());
    let (ask, _) = cd.access.ask(&v, &dev(&bl)).await.unwrap();
    assert!(bl.access.answer(&ask, 1).await.unwrap().is_some());
    assert_eq!(
        (opens(), reads()),
        (o1, r1),
        "the second ask re-opened or re-read"
    );

    // A list change removing carol: her ask gets no answer.
    al.access
        .change_list(&p, readers(&[w.ns("bob")]))
        .await
        .unwrap();
    bl.take(&al, &w.ns("alice")).await;
    let (ask, _) = cd.access.ask(&v, &dev(&bl)).await.unwrap();
    assert!(bl.access.answer(&ask, 1).await.unwrap().is_none());
    assert!(opens() > o1);
    // The owner still is answered, from the payload memo.
    let (ask, _) = al.access.ask(&v, &dev(&bl)).await.unwrap();
    assert!(bl.access.answer(&ask, 1).await.unwrap().is_some());
    assert_eq!(reads(), r1);

    // A forget of the payload: no answer.
    bl.objects
        .store()
        .forget_value_held_by(v.name(), &[])
        .unwrap();
    let (ask, _) = al.access.ask(&v, &dev(&bl)).await.unwrap();
    assert!(bl.access.answer(&ask, 1).await.unwrap().is_none());
}

/// F10: `forgettable` computes the policy's data heads once, not once per version.
#[tokio::test]
async fn ah7_forgettable_linear() {
    let w = World::new().await;
    let al = w.device("alice", "laptop").await;
    let (p, pv) = al.create("photos", &[]).await;
    for i in 0..5u16 {
        al.put(
            &pv,
            Some(oid(al.person(), &format!("doc{i}"))),
            vec![],
            payload(i, 9_000),
        )
        .await
        .unwrap();
    }
    al.objects.store().set_retention(KeepPolicy::Heads).unwrap();
    let runs = || {
        al.access
            .held
            .head_runs
            .load(std::sync::atomic::Ordering::SeqCst)
    };
    let before = runs();
    al.refresh().await;
    assert_eq!(al.policy.held_data(&p).await.unwrap().len(), 5);
    assert!(al.access.forgettable(&p).await.unwrap().is_empty());
    assert_eq!(runs(), before + 1);
}

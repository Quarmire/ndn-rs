//! no1–no3 (SHAPES-DATA-CORE §13.5): held copies (HC1, HC2), their asks beside hold-proof
//! asks, sources, and a Nack ending an ask.

use std::time::{Duration, Instant};

use bytes::Bytes;
use ndn_face_local::InProcFace;
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::lp::encode_lp_nack;
use ndn_packet::{Data, Interest, NackReason, Name, NameComponent};
use ndn_refusal::NextStep;
use ndn_transport::Transport;

use super::put::node;
use super::{KEY, TestSigner, alice, data_draft, is, n, objects, pol_draft, test_store};
use crate::held::copy_ask;
use crate::wire::sha256;
use crate::{HeldAsk, Net, Store, Value, VersionName, held_answer, held_ask};

/// The device whose store the tests ask.
const HOLDER: &str = "/carol/member/phone";

fn interest(name: Name) -> Interest {
    Interest::decode(InterestBuilder::new(name).build()).unwrap()
}

fn copy_of(name: &Name) -> Interest {
    interest(copy_ask(&n(HOLDER), [7; 8], name))
}

fn data(name: Name, content: &[u8]) -> Bytes {
    DataBuilder::new(name, content).sign_digest_sha256()
}

/// `packet` wrapped as an answer to `ask`.
fn wrapped(ask: &Interest, packet: &[u8]) -> Bytes {
    data((*ask.name).clone(), packet)
}

/// Answers every ask under `/<HOLDER>/32=held` from `s` and Nacks the rest; the names asked.
fn holder(face: InProcFace, s: Store) -> tokio::sync::mpsc::UnboundedReceiver<Name> {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok(w) = face.recv_bytes().await {
            let w: Bytes = w;
            let i = Interest::decode(w.clone()).unwrap();
            let _ = tx.send((*i.name).clone());
            let reply = held_ask(&n(HOLDER), &i)
                .and_then(|_| held_answer(&s, &i))
                .unwrap_or_else(|| encode_lp_nack(NackReason::NoRoute, &w));
            face.send_bytes(reply).await.unwrap();
        }
    });
    rx
}

/// Notices are given by whoever announces them, once they are synced: serving a person's name
/// gives none of its devices' away.
#[test]
fn no1_serving_a_name_gives_no_notice() {
    let (_, s) = test_store();
    let notice = n("/bob/member/d/32=ntc/%01%02/seq=3");
    let beside = n("/bob/member/d/note/1");
    for x in [&notice, &beside] {
        s.insert(data(x.clone(), b"x")).unwrap();
    }
    assert!(crate::net::answer(&s, &interest(notice)).is_none());
    assert!(crate::net::answer(&s, &interest(beside)).is_some());
}

#[tokio::test]
async fn no1_a_held_copy_comes_back_byte_for_byte() {
    let (_, s) = test_store();
    let a = alice(&s);
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    let v = a
        .put(data_draft(&a, "doc", &p, b"hello".to_vec()).await)
        .await
        .unwrap();
    let version = s.fetch(v.name()).unwrap().unwrap();
    let notice = data(n("/bob/member/d/32=ntc/%01%02/seq=3"), b"a notice");
    let key = n("/bob/member/d/KEY/1");
    let cert = |issuer: &str, v: u64| {
        let name = key.clone().append(issuer).append_version(v);
        data(name, &v.to_be_bytes())
    };
    let ctx = n("/bob/32=trust-context");
    let context = |v: u64| data(ctx.clone().append_version(v), &v.to_be_bytes());
    let manifest = data(
        ctx.clone().append("32=cut-manifest").append_version(9_999),
        b"m",
    );
    for w in [
        &notice,
        &cert("NA", 2),
        &cert("NDNCERT", 300),
        &cert("self", 41),
        &context(2),
        &context(300),
        &context(41),
        &manifest,
    ] {
        s.insert(w.clone()).unwrap();
    }
    s.sync().unwrap();

    let (node, face) = node();
    let net = Net::new(node, Duration::from_millis(500));
    let mut asked = holder(face, s.clone());
    let name_of = |w: &Bytes| (*Data::decode(w.clone()).unwrap().name).clone();
    for (name, digest, want) in [
        (v.name().clone(), None, &version),
        (v.name().clone(), Some(sha256(&version)), &version),
        (name_of(&notice), None, &notice),
        (key.clone(), None, &cert("NDNCERT", 300)),
        (name_of(&cert("NA", 2)), None, &cert("NA", 2)),
        (ctx.clone(), None, &context(300)),
    ] {
        let got = net.fetch_held(&n(HOLDER), &name, digest).await.unwrap();
        assert_eq!(got, *want, "{name}");
    }
    // Every ask has a nonce of its own.
    let mut nonces = std::collections::BTreeSet::new();
    while let Ok(name) = asked.try_recv() {
        match held_ask(&n(HOLDER), &interest(name.clone())) {
            Some(HeldAsk::Copy { nonce, .. }) => assert!(nonces.insert(nonce)),
            other => panic!("{name}: {other:?}"),
        }
    }
    assert_eq!(nonces.len(), 6);
    // The wrapper: named as the ask, DigestSha256, never fresh.
    let ask = copy_of(v.name());
    let w = Data::decode(held_answer(&s, &ask).unwrap()).unwrap();
    assert_eq!(w.name, ask.name);
    assert_eq!(
        w.sig_info().unwrap().sig_type,
        ndn_packet::SignatureType::DigestSha256
    );
    assert_eq!(
        w.meta_info().and_then(|m| m.freshness_period),
        Some(Duration::ZERO)
    );
}

#[tokio::test]
async fn no1_what_no_holder_gives() {
    let (_, s) = test_store();
    let sized = |name: &str, len: usize| {
        let empty = data(n(name), &vec![1; len]).len() - len;
        data(n(name), &vec![1; len - empty])
    };
    let (fits, over) = (sized("/x/fits", 8_000), sized("/x/over", 8_001));
    assert_eq!((fits.len(), over.len()), (8_000, 8_001));
    let hop = data(n("/localhop/nfd/x"), b"hop");
    let cap = data(n("/bob/32=cap/r/v"), b"cap");
    for w in [&fits, &over, &hop, &cap] {
        s.insert(w.clone()).unwrap();
    }
    assert!(held_answer(&s, &copy_of(&n("/x/fits"))).is_some());
    for name in [
        n("/x/over"),
        n("/localhost/nfd/status"),
        n("/localhost/ndn-object/keep"),
        n("/localhop/nfd/x"),
        n("/bob/32=cap/r/v"),
        n("/x/unheld"),
        n("/bob/member/d/KEY/unheld"),
    ] {
        assert!(held_answer(&s, &copy_of(&name)).is_none(), "{name}");
    }
    let (node, _face) = node();
    let net = Net::new(node, Duration::from_millis(100));
    for (holder, name) in [
        (HOLDER, "/localhost/nfd/x"),
        (HOLDER, "/localhop/nfd/x"),
        ("/localhop/nfd", "/x"),
    ] {
        let e = net
            .fetch_held(&n(holder), &n(name), None)
            .await
            .unwrap_err();
        assert!(is(&e, NextStep::FixRequest, 2), "{holder} {name}: {e}");
    }
}

/// HC2: an answer counts only for the packet that was wanted.
#[tokio::test]
async fn no1_a_wrapper_around_another_packet_is_passed_over() {
    let (node, face) = node();
    let net = Net::new(node, Duration::from_millis(300));
    let good = data(n("/x/y"), b"good");
    let forged = data(n("/x/y"), b"forged");
    let (g, f) = (good.clone(), forged.clone());
    let far = tokio::spawn(async move {
        for last in [Some(g.clone()), Some(f.clone()), None] {
            let w: Bytes = face.recv_bytes().await.unwrap();
            let i = Interest::decode(w).unwrap();
            let other = data(n("/x/z"), b"other");
            for packet in [Some(other), Some(Bytes::from_static(b"no packet")), last]
                .into_iter()
                .flatten()
            {
                face.send_bytes(wrapped(&i, &packet)).await.unwrap();
                // The asker listens again once it has passed this one over.
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        face
    });
    let d = Some(sha256(&good));
    assert_eq!(
        net.fetch_held(&n(HOLDER), &n("/x/y"), d).await.unwrap(),
        good
    );
    for (digest, why) in [(d, "another copy at the name"), (None, "another packet")] {
        let e = net
            .fetch_held(&n(HOLDER), &n("/x/y"), digest)
            .await
            .unwrap_err();
        assert!(is(&e, NextStep::RetryLater, 2), "{why}: {e}");
    }
    far.await.unwrap();
}

/// A held-copy ask and a hold proof's never have each other's shape (`ndn-access`'s no2 has
/// one handler answer both).
#[tokio::test]
async fn no2_a_copy_and_a_proof_have_different_shapes() {
    let h = n(HOLDER);
    let under = |parts: Vec<NameComponent>| {
        let held = NameComponent::keyword(Bytes::from_static(b"held"));
        interest(
            std::iter::once(held)
                .chain(parts)
                .fold(h.clone(), Name::append_component),
        )
    };
    let g = |v: &[u8]| NameComponent::generic(Bytes::copy_from_slice(v));
    let wanted = n("/a/b/c/d/e/f/g");
    assert_eq!(
        held_ask(&h, &copy_of(&wanted)),
        Some(HeldAsk::Copy {
            nonce: [7; 8],
            name: wanted.clone()
        })
    );
    let (_, s) = test_store();
    let a = alice(&s);
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    let mut proof: Vec<NameComponent> = p.name().components().to_vec();
    proof.push(g(&[1; 16]));
    let i = under(proof);
    assert_eq!(held_ask(&h, &i), Some(HeldAsk::Proof));
    assert!(held_answer(&s, &i).is_none(), "a proof gets no copy");
    let tlv = wanted.encode_to_tlv();
    for bad in [
        vec![],
        vec![g(&tlv)],
        vec![g(&[7; 7]), g(&tlv)],
        vec![g(&[7; 8]), g(b"no name")],
        vec![g(&[7; 8]), g(&[&tlv[..], b"\x01"].concat())],
        vec![g(&[7; 8]), g(&tlv), g(b"x")],
    ] {
        let i = under(bad);
        assert_eq!(held_ask(&h, &i), None, "{}", i.name);
        assert!(held_answer(&s, &i).is_none(), "{}", i.name);
    }
    assert_eq!(held_ask(&n("/bob/member/d"), &copy_of(&wanted)), None);
}

/// `with_sources`: the name itself, then each holder in turn, for `Objects::value` too.
#[tokio::test]
async fn no3_the_name_then_the_holders() {
    let (_, s) = test_store();
    let a = alice(&s);
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    let v: VersionName = a
        .put(data_draft(&a, "big", &p, vec![8; 6000]).await)
        .await
        .unwrap();
    let (node, face) = node();
    s.sync().unwrap();
    let away = n("/dave/member/away");
    let net = Net::new(node, Duration::from_secs(4)).with_sources(vec![away.clone(), n(HOLDER)]);
    let mut asked = holder(face, s.clone());

    let got = net.fetch(v.name(), None).await.unwrap();
    assert_eq!(got, s.fetch(v.name()).unwrap().unwrap());
    let order: Vec<Name> = std::iter::from_fn(|| asked.try_recv().ok()).collect();
    assert_eq!(order.len(), 3);
    assert_eq!(order[0], *v.name());
    assert!(order[1].has_prefix(&away));
    assert!(order[2].has_prefix(&n(HOLDER)));

    let (_, mine) = test_store();
    let signer = TestSigner::new(7, KEY);
    let own = signer.public();
    let reader = objects(&mine, std::sync::Arc::new(signer), own).unwrap();
    let t = Instant::now();
    let value = reader.value(&v, Some(&net)).await.unwrap();
    assert_eq!(value, Value::Plain(Bytes::from(vec![8; 6000])));
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    let pieces = std::iter::from_fn(|| asked.try_recv().ok())
        .filter(|x| x.has_prefix(&n(HOLDER)))
        .count();
    assert!(pieces > 2, "the envelope and each piece: {pieces}");
}

/// A forwarder with no route Nacks: the ask is over at once.
#[tokio::test]
async fn no3_a_nack_ends_a_fetch() {
    let (node, face) = node();
    let net = Net::new(node, Duration::from_secs(4));
    let far = tokio::spawn(async move {
        let i: Bytes = face.recv_bytes().await.unwrap();
        assert_eq!(*Interest::decode(i.clone()).unwrap().name, n("/x/y"));
        face.send_bytes(encode_lp_nack(NackReason::NoRoute, &i))
            .await
            .unwrap();
        face
    });
    let t = Instant::now();
    let e = net.fetch(&n("/x/y"), None).await.unwrap_err();
    assert!(is(&e, NextStep::RetryLater, 2), "{e}");
    assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
    far.await.unwrap();
}

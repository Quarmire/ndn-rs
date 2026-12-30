//! ak1 (reader tags link nothing; the key packet's AAD) and ak2 (a relabelled `WRAPPED`).

use std::collections::BTreeSet;

use ndn_object::envelope;
use ndn_refusal::NextStep;
use ndn_security::{RecipientKey, Sealed, reader_tag_for};
use ndn_signer::{KeyOpener, OpenedKey};
use sha2::{Digest, Sha256};

use super::assert_reason;
use super::world::*;
use crate::lists::key_draft;
use crate::wire::{KeyName, ListName, decode_wrapped};

/// What a guesser holding only public material can compute for reader key `r` under a list
/// version's plain parts: every candidate tag it could test against a packet's `<B>`.
fn guesses(t_pub: &[u8; 32], lid: &[u8], avd: &[u8; 32], r: &[u8; 32]) -> Vec<[u8; 16]> {
    let h = |parts: &[&[u8]]| -> [u8; 16] {
        let mut d = Sha256::new();
        for p in parts {
            d.update(p);
        }
        d.finalize()[..16].try_into().unwrap()
    };
    let mut out = vec![
        h(&[r]),
        h(&[t_pub, r]),
        h(&[r, t_pub]),
        h(&[lid, r]),
        h(&[avd, r]),
        h(&[lid, avd, r]),
        h(&[t_pub, avd, r]),
    ];
    // The tag function itself, fed public halves where secrets belong.
    for (secret, public) in [(t_pub, r), (r, t_pub)] {
        if let Ok(t) = reader_tag_for(secret, public) {
            out.push(t);
        }
    }
    out
}

#[tokio::test]
async fn ak1_reader_tags_link_nothing_and_the_aad_is_the_object_prefix() {
    let w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let bob = w.device("bob", "laptop").await;
    let (p1, _) = laptop.create("photos", &[]).await;
    let (p2, _) = laptop.create("notes", &[]).await;
    let rs = readers(&[w.ns("bob"), w.ns("carol"), w.ns("dave")]);
    let a1 = laptop.access.create_list(&p1, rs.clone()).await.unwrap();
    let a2 = laptop.access.change_list(&p1, rs.clone()).await.unwrap();
    let b1 = laptop.access.create_list(&p2, rs.clone()).await.unwrap();
    bob.take(&laptop, &w.ns("alice")).await;

    // Bob's tag differs across two versions of one list and across two lists.
    let mut tags = Vec::new();
    for c in [&a1, &a2, &b1] {
        let (name, _) = own_packet(&bob, &*bob.opener, c.version.name())
            .await
            .unwrap();
        let tag = KeyName::parse(&name).unwrap().tag;
        // Only `t` (inside the sealed reader list) makes it: the owner side recomputes it.
        let rl = reader_list(&bob, c.version.name()).await;
        assert_eq!(
            reader_tag_for(rl.t.expose(), &w.p("bob").enc_now().public()).unwrap(),
            tag
        );
        tags.push(tag);
    }
    let distinct: BTreeSet<[u8; 16]> = tags.iter().copied().collect();
    assert_eq!(distinct.len(), 3, "one reader's tags never repeat");

    // A guesser with every person's public key and every list version's plain parts
    // (Names, A_TAG_KEY, envelopes) matches no tag: no better than chance (2^-128 a try).
    let publics: Vec<[u8; 32]> = w
        .persons
        .values()
        .flat_map(|p| p.enc.iter().map(Enc::public))
        .collect();
    let mut tries = 0usize;
    let mut hits = 0usize;
    for c in [&a1, &a2, &b1] {
        let a = c.version.name();
        let l = ListName::parse(a).unwrap();
        let acl = list_acl(&laptop, a).await;
        let packet_tags: Vec<[u8; 16]> = packets(&laptop, a)
            .iter()
            .map(|k| KeyName::parse(k).unwrap().tag)
            .collect();
        assert_eq!(packet_tags.len(), 4, "three readers and the owner");
        for r in &publics {
            for g in guesses(&acl.tag_key, &l.lid.0, &l.vd, r) {
                tries += packet_tags.len();
                hits += packet_tags.iter().filter(|t| **t == g).count();
            }
        }
    }
    assert!(tries > 0);
    assert_eq!(hits, 0, "{hits} of {tries} guesses matched a tag");

    // The key packet's AAD is its object prefix's Name TLV.
    let (name, wire) = own_packet(&bob, &*bob.opener, a1.version.name())
        .await
        .unwrap();
    let wrapped = decode_wrapped(&envelope(&wire).unwrap().inline.unwrap()).unwrap();
    let eph: [u8; 32] = wrapped[..32].try_into().unwrap();
    let sealed = Sealed::from_bytes(&wrapped[32..]).unwrap();
    let mine = RecipientKey::from_bytes(w.p("bob").enc_now().secret);
    let prefix = KeyName::parse(&name).unwrap().prefix();
    assert_eq!(
        prefix,
        ndn_packet::Name::from_components(name.components()[..name.len() - 1].iter().cloned())
    );
    let ck = mine
        .unwrap_ck(&eph, &sealed, &prefix.encode_to_tlv())
        .expect("the object prefix opens it");
    assert!(
        mine.unwrap_ck(&eph, &sealed, &name.encode_to_tlv())
            .is_err(),
        "the version Name is not the AAD (D4.4)"
    );
    let l = ListName::parse(a1.version.name()).unwrap();
    list_acl(&bob, a1.version.name())
        .await
        .open(&OpenedKey::new(ck), &l)
        .expect("the CK opens the list version's readers");
}

#[tokio::test]
async fn ak2_a_relabelled_wrapped_refuses_15() {
    let w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let bob = w.device("bob", "laptop").await;
    let carol = w.device("carol", "d").await;
    let (p, _) = laptop.create("photos", &[]).await;
    let rs = readers(&[w.ns("bob"), w.ns("carol")]);
    let a1 = laptop.access.create_list(&p, rs.clone()).await.unwrap();
    let a2 = laptop.access.change_list(&p, rs).await.unwrap();
    bob.take(&laptop, &w.ns("alice")).await;
    carol.take(&laptop, &w.ns("alice")).await;
    let l1 = ListName::parse(a1.version.name()).unwrap();
    let l2 = ListName::parse(a2.version.name()).unwrap();
    let (_, bob_wire) = own_packet(&bob, &*bob.opener, &l1.name()).await.unwrap();
    let wrapped = decode_wrapped(&envelope(&bob_wire).unwrap().inline.unwrap()).unwrap();
    // Bob's tag under A2 (another <A vd>) and Carol's under A1 (another <B>).
    let bob_t2 = bob
        .opener
        .tags(&list_acl(&bob, &l2.name()).await.tag_key)
        .await
        .unwrap()[0];
    let carol_t1 = carol
        .opener
        .tags(&list_acl(&carol, &l1.name()).await.tag_key)
        .await
        .unwrap()[0];
    let pv = laptop.head(&p).await;
    let claim = laptop.access.claim(&pv.pid()).await.unwrap();
    let made = laptop
        .access
        .put(vec![
            key_draft(&l2, l2.lid, &bob_t2, &wrapped, &pv, &claim),
            key_draft(&l1, l1.lid, &carol_t1, &wrapped, &pv, &claim),
        ])
        .await
        .unwrap();
    let other_a = laptop.wire(made[0].name());
    let other_b = laptop.wire(made[1].name());
    // Bob opens his real packet; the copy under A2 refuses 15.
    unwrapped(&*bob.opener, &bob_wire).await;
    assert_reason(
        shown(bob.opener.unwrap(&other_a).await),
        NextStep::FixRequest,
        15,
    );
    // Carol finds her tag at the relabelled packet and it does not open: 15.
    assert_reason(
        shown(carol.opener.unwrap(&other_b).await),
        NextStep::FixRequest,
        15,
    );
}

/// The key's certificate is by the person's CA, whose own certificate isn't here, as after a start:
/// it is asked for, and the key isn't refused. Once it is in the store the key resolves; one that
/// somebody made up is no help, and is asked for still.
#[tokio::test]
async fn ak3_an_issuer_that_isn_t_here_is_asked_for() {
    let mut w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let bob = w.ns("bob");
    let ca = Key::new(bob.clone().append("CA").append("KEY").append("ca"));
    let by_ca = |by: Key, name: ndn_packet::Name, content: Vec<u8>| async move {
        let by = by.signer();
        let cert = ndn_security::encode_cert_data(&name, &content, &by, 0, u64::MAX);
        cert.await.unwrap()
    };
    let new = w.new_enc("bob").await;
    w.persons.get_mut("bob").unwrap().certs.pop();
    w.publish("bob", |p| {
        p.listed = 1;
        p.ca = Some(p.ns.clone().append("CA"));
    });
    laptop.adopt(&w.p("bob").ctx);
    let of_key = new.key.clone().append("NDNCERT").append_version(1);
    let spki = ndn_security::wrap_x25519(&new.public()).to_vec();
    laptop.insert(&[by_ca(ca.clone(), of_key, spki).await]);
    let asked = async || match laptop.access.keys.current(&bob).await {
        crate::keys::KeyAnswer::Unproven(want) => want,
        other => panic!("{other:?}"),
    };
    let want = asked().await;
    assert!(want.len() == 1 && want[0].has_prefix(&ca.name), "{want:?}");
    let of_ca = ca.name.clone().append("NA").append_version(1);
    let mallory = w.p("mallory").root.clone();
    laptop.insert(&[by_ca(mallory, of_ca, ca.raw().to_vec()).await]);
    assert_eq!(asked().await, want);
    // One that names an issuer under him that there isn't: that one isn't asked for in its place.
    let nobody = Key::new(bob.clone().append("CA").append("KEY").append("nobody"));
    let of_ca = ca.name.clone().append("NA").append_version(3);
    laptop.insert(&[by_ca(nobody, of_ca, ca.raw().to_vec()).await]);
    assert_eq!(asked().await, want);
    let root = w.p("bob").root.clone();
    let of_ca = ca.name.clone().append("NA").append_version(2);
    laptop.insert(&[by_ca(root, of_ca, ca.raw().to_vec()).await]);
    match laptop.access.keys.current(&bob).await {
        crate::keys::KeyAnswer::Key(k) => assert_eq!(k.public, new.public()),
        other => panic!("{other:?}"),
    }
}

/// A planted higher-version certificate of a reader's listed key that fails `resolve`
/// (expired) does not hide the real one: certificates are tried newest first.
#[tokio::test]
async fn ak3_a_planted_newer_certificate_does_not_block_the_real_one() {
    let mut w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let bob_pub = w.p("bob").enc_now().public();
    let planted = w
        .certify("bob", 0, &ndn_security::wrap_x25519(&bob_pub), 1)
        .await;
    laptop.insert(&[planted]);
    match laptop.access.keys.current(&w.ns("bob")).await {
        crate::keys::KeyAnswer::Key(k) => assert_eq!(k.public, bob_pub),
        other => panic!("the real certificate resolves: {other:?}"),
    }
}

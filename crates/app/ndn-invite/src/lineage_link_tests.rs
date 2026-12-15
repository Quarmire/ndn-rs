//! An ask and an answer fit one packet (spec §16.4) of [`INTRO_PACKET_MAX`]: the longest
//! packet the local path between an app and its forwarder carries
//! (`tlv_codec::MAX_FRAME_SIZE`, the unix socket's frame, which the shared-memory plane's slot
//! holds too). Over a UDP or QUIC face the link service fragments it to the link's MTU
//! (NDNLPv2) and the receiving forwarder's decode stage reassembles it. An ask or an answer at
//! the lineage's bounds, with the longest chain of certificates, fits; one that would not is
//! refused before it is sent.

/// What a lineage at its bounds adds to an ask or an answer beyond its own octets: the
/// `LINEAGE` field's type and length (4), and each enclosing TLV's length growing by up to
/// 2 octets (the sealed field, the parameters, the packet).
const LINEAGE_FRAMING: usize = 16;

/// The octets one certificate of a chain is counted at: an RSA-4096 certificate's, the
/// longest key a certificate of this stack names, with its name and validity.
const CERT_OCTETS: usize = 2048;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use dashmap::DashMap;
use ndn_engine::stages::TlvDecodeStage;
use ndn_engine::{Action, DecodedPacket, DropReason};
use ndn_face::UdpFace;
use ndn_foundation_types::Name;
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_security::confidentiality::RecipientKey;
use ndn_security::self_certifying::{LINEAGE_OCTETS_MAX, LINEAGE_VERSIONS_MAX};
use ndn_transport::{Face, FaceId, FaceTable, LpLinkService, Transport};
use tokio::net::UdpSocket;

use crate::error::InviteError;
use crate::host::Role;
use crate::join_kit::kit_config;
use crate::sealed::{open_ask, seal_ask};
use crate::test_kit::{Calls, Net, Person, Setup, alice, alice_offers, ask, start};
use crate::wire::{AskBody, INTRO_PACKET_MAX, IntroAsk, NONCE_LEN, offer_name};
use ndn_heap::NextStep;
use ndn_pair_code::intro_prefix;
use ndn_security::SecurityManager;
use tokio_util::sync::CancellationToken;

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

/// A Data packet of exactly `octets` octets (a TLV length's width can skip a size, so
/// the name takes up the slack; no TLV is 255 or 256 octets whole).
fn data_of(tag: u8, octets: usize) -> Bytes {
    for content in (0..octets).rev() {
        for pad in 0..4 {
            let name = n("/alice/v").append(vec![tag; 1 + pad]);
            let wire = DataBuilder::new(name, &vec![tag; content]).sign_digest_sha256();
            if wire.len() == octets {
                return wire;
            }
        }
    }
    panic!("no Data of exactly {octets} octets")
}

/// The largest lineage an ask carries: the most versions, the most octets in all.
fn maximal_lineage() -> Vec<Bytes> {
    let small = 200;
    let mut lineage: Vec<Bytes> = (0..LINEAGE_VERSIONS_MAX as u8 - 1)
        .map(|tag| data_of(tag, small))
        .collect();
    lineage.push(data_of(
        0xFF,
        LINEAGE_OCTETS_MAX - small * (LINEAGE_VERSIONS_MAX - 1),
    ));
    lineage
}

/// A maximal-lineage ask, sealed to the inviter's seal key and sent through a real
/// UDP face on loopback, reaches the inviter's forwarder whole: it opens to the ask
/// that was sent, lineage and all.
#[tokio::test]
async fn a_maximal_lineage_ask_crosses_a_udp_face_whole() {
    let inviter = n("/alice/laptop");
    let seal = RecipientKey::generate();
    let lineage = maximal_lineage();
    assert_eq!(lineage.len(), LINEAGE_VERSIONS_MAX);
    assert_eq!(
        lineage.iter().map(Bytes::len).sum::<usize>(),
        LINEAGE_OCTETS_MAX
    );
    let body = AskBody {
        offer: offer_name(&inviter, &[0x81; 16]),
        nonce: [6; NONCE_LEN],
        proof: [7; 32],
        credentials: vec![data_of(0xC1, 600), data_of(0xC2, 600)],
        lineage,
        asker: data_of(0xA5, 300),
    };
    let aad = intro_prefix(&inviter).encode_to_tlv();
    let sealed = seal_ask(&seal.public(), &aad, &body.encode()).unwrap();
    let params = IntroAsk {
        ephemeral: sealed.ephemeral,
        key: sealed.key,
        sealed: sealed.sealed,
    }
    .encode();
    let interest = InterestBuilder::new(intro_prefix(&inviter))
        .lifetime(Duration::from_secs(4))
        .app_parameters(params.to_vec())
        .build();

    let loopback: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let (tx, rx) = (
        UdpSocket::bind(loopback).await.unwrap(),
        UdpSocket::bind(loopback).await.unwrap(),
    );
    let (tx_addr, rx_addr) = (tx.local_addr().unwrap(), rx.local_addr().unwrap());
    let sender = Face::from_parts(
        Arc::new(UdpFace::from_socket(FaceId(1), tx, rx_addr)),
        Arc::new(LpLinkService::new()),
    );
    let receiver = UdpFace::from_socket(FaceId(2), rx, tx_addr);
    let mtu = sender.transport.send_mtu().unwrap();
    assert!(interest.len() > mtu, "the ask is over one datagram");
    sender.send_bytes(interest.clone()).await.unwrap();

    let decode = TlvDecodeStage::new(Arc::new(FaceTable::new()), Arc::new(DashMap::new()));
    let got = loop {
        let frame = tokio::time::timeout(Duration::from_secs(5), receiver.recv_bytes())
            .await
            .expect("every fragment of the ask arrives")
            .unwrap();
        assert!(
            frame.len() <= mtu,
            "a {} B datagram over the {mtu} B MTU",
            frame.len()
        );
        match decode.decode_inbound(frame, FaceId(2), 0, 0) {
            Action::Continue(ctx) => break ctx,
            Action::Drop(DropReason::FragmentCollect) => {}
            _ => panic!("a fragment of the ask was dropped"),
        }
    };
    let DecodedPacket::Interest(got) = got.packet else {
        panic!("the ask reassembles to an Interest");
    };
    let ask = IntroAsk::decode(got.app_parameters().unwrap().clone()).unwrap();
    let plain = open_ask(&seal, &aad, &ask.ephemeral, &ask.key, &ask.sealed).unwrap();
    assert_eq!(AskBody::decode(Bytes::from(plain)).unwrap(), body);
}

/// The bound is what the local path carries: the unix socket's frame, which the
/// shared-memory plane's slot holds as well.
#[test]
fn the_intro_bound_is_the_frame_the_local_path_carries() {
    assert_eq!(INTRO_PACKET_MAX, ndn_transport::tlv_codec::MAX_FRAME_SIZE);
}

/// An ask and an answer at the lineage's bounds fit one packet: a real ask (an asker's
/// credentials, sealed) and a real accepted answer (the inviter's credentials and its grant),
/// each with `LINEAGE_OCTETS_MAX` more and a chain of `CHAIN_MAX` certificates more, are
/// within [`INTRO_PACKET_MAX`].
#[tokio::test]
async fn an_ask_and_an_answer_at_the_lineage_bounds_fit_one_packet() {
    let most = LINEAGE_OCTETS_MAX + LINEAGE_FRAMING + crate::credentials::CHAIN_MAX * CERT_OCTETS;
    let a = alice().await;
    let bob = Person::new("/bob");
    let phone = start(&bob, "/bob/phone").await;
    let (name, params) = ask(&phone, &a.laptop, &a.offer(), &a.secret, &[]);
    let interest = InterestBuilder::new(intro_prefix(&a.laptop.name))
        .lifetime(Duration::from_secs(4))
        .app_parameters(params.to_vec())
        .build();
    let asked = interest.len() + most;
    assert!(
        asked <= INTRO_PACKET_MAX,
        "an ask at the lineage's bounds takes {asked} octets, over {INTRO_PACKET_MAX}"
    );
    let answer = a
        .laptop
        .invites
        .inner()
        .answer_intro(&name, Some(params))
        .await
        .expect("the ask is answered");
    let answered = answer.len() + most;
    assert!(
        answered <= INTRO_PACKET_MAX,
        "an answer at the lineage's bounds takes {answered} octets, over {INTRO_PACKET_MAX}"
    );
}

/// A person whose signed trust context fits one packet by itself (it is fetched alone),
/// but with little room to spare: it holds many anchors. An ask or an answer that carries
/// it, with a certificate and the rest, is over one packet.
fn bulky(ns: &str) -> Person {
    const VALIDITY_MS: u64 = 365 * 24 * 3_600_000;
    let mgr = SecurityManager::new();
    let anchor = |key: &str| {
        let name = mgr
            .generate_ed25519(n(ns).append("KEY").append(key))
            .unwrap();
        let signer = mgr.get_signer_sync(&name).unwrap();
        let cert = mgr
            .issue_self_signed(&name, signer.public_key().unwrap(), VALIDITY_MS)
            .unwrap();
        (signer, cert)
    };
    let (root, root_cert) = anchor("ns");
    let context = |extra: &[ndn_security::Certificate]| {
        let ctx = ndn_security::SignedTrustContext::hierarchical(n(ns)).with_version(1);
        for c in std::iter::once(&root_cert).chain(extra) {
            assert!(ctx.add_anchor(c.clone()));
        }
        let signed = ctx.sign_into_data(root.as_ref()).unwrap().raw().clone();
        (ctx, signed)
    };
    let mut extra = Vec::new();
    loop {
        extra.push(anchor(&format!("a{}", extra.len())).1);
        if context(&extra).1.len() > INTRO_PACKET_MAX - 300 {
            extra.pop();
            break;
        }
    }
    let (ctx, signed) = context(&extra);
    Person {
        root,
        ctx: Arc::new(ctx),
        signed,
    }
}

/// An asker whose ask would take more than one packet is refused before it is sent, as
/// its own to fix (`Local`), saying the bound; the inviter adopts nothing of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ask_over_one_packet_is_refused_before_it_is_sent() {
    let net = Net::new().await;
    let cancel = CancellationToken::new();
    let alice = Person::new("/alice");
    let calls = Arc::new(Calls::default());
    let laptop = Setup::new(&alice, "/alice/laptop")
        .config(kit_config())
        .calls(Arc::clone(&calls))
        .on(&net, &cancel)
        .start()
        .await;
    let offered = alice_offers(laptop, alice, Role::Writer).await;
    let bob = bulky("/bob");
    let phone = Setup::new(&bob, "/bob/phone")
        .config(kit_config())
        .on(&net, &cancel)
        .start()
        .await;
    let got = phone.invites.join(&offered.code.link).await;
    let Err(e @ InviteError::Local { reason }) = &got else {
        panic!("an ask over one packet was not refused at the asker: {got:?}");
    };
    assert!(reason.contains(&INTRO_PACKET_MAX.to_string()), "{reason}");
    assert_eq!(e.next(), NextStep::FixLocal);
    assert!(
        !calls.adopted(),
        "the inviter adopted the asker's namespace"
    );
    cancel.cancel();
}

/// An inviter whose answer would take more than one packet answers a refusal that says so
/// instead, before anything of the use is done: nothing of the asker is adopted, and the
/// asker is told to ask the inviter (`AskOwner`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_over_one_packet_is_refused_before_anything_is_done() {
    let net = Net::new().await;
    let cancel = CancellationToken::new();
    let alice = bulky("/alice");
    let calls = Arc::new(Calls::default());
    let laptop = Setup::new(&alice, "/alice/laptop")
        .config(kit_config())
        .calls(Arc::clone(&calls))
        .on(&net, &cancel)
        .start()
        .await;
    let offered = alice_offers(laptop, alice, Role::Writer).await;
    let bob = Person::new("/bob");
    let phone = Setup::new(&bob, "/bob/phone")
        .config(kit_config())
        .on(&net, &cancel)
        .start()
        .await;
    let got = phone.invites.join(&offered.code.link).await;
    let Err(e @ InviteError::Refused(why)) = &got else {
        panic!("an answer over one packet was not refused: {got:?}");
    };
    assert!(
        why.to_string().contains(&INTRO_PACKET_MAX.to_string()),
        "{why}"
    );
    assert_eq!(e.next(), NextStep::AskOwner);
    assert!(!calls.adopted(), "the asker's namespace was adopted");
    cancel.cancel();
}

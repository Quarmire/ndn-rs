//! A lineage at its bounds rides the links an ask takes (spec §16.4). Over a UDP face the
//! link service fragments the ask to the link's MTU (NDNLPv2) and the receiving forwarder's
//! decode stage reassembles it; but not every face fragments: an NFD peer takes at most
//! `MAX_NDN_PACKET_SIZE` (8,800 octets) whole, and the shared-memory plane between an app and
//! its forwarder a slot of 8,960. So an ask or an answer at the lineage's bounds fits one
//! packet of 8,800 octets.

/// The most octets any face in use carries as one packet: NDN's `MAX_NDN_PACKET_SIZE`.
const PACKET_MAX: usize = 8800;

/// What a lineage at its bounds adds to an ask or an answer beyond its own octets: the
/// `LINEAGE` field's type and length (4), and each enclosing TLV's length growing by up to
/// 2 octets (the sealed field, the parameters, the packet).
const LINEAGE_FRAMING: usize = 16;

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

use crate::sealed::{open_ask, seal_ask};
use crate::test_kit::{Person, alice, ask, start};
use crate::wire::{AskBody, IntroAsk, NONCE_LEN, intro_prefix, offer_name};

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

/// An ask and an answer at the lineage's bounds fit one packet every face carries whole:
/// a real ask (an asker's credentials, sealed) and a real accepted answer (the inviter's
/// credentials and its grant), each with `LINEAGE_OCTETS_MAX` more, are within 8,800 octets.
#[tokio::test]
async fn an_ask_and_an_answer_at_the_lineage_bounds_fit_one_packet() {
    let a = alice().await;
    let bob = Person::new("/bob");
    let phone = start(&bob, "/bob/phone").await;
    let (name, params) = ask(&phone, &a.laptop, &a.offer(), &a.secret, &[]);
    let interest = InterestBuilder::new(intro_prefix(&a.laptop.name))
        .lifetime(Duration::from_secs(4))
        .app_parameters(params.to_vec())
        .build();
    let asked = interest.len() + LINEAGE_OCTETS_MAX + LINEAGE_FRAMING;
    assert!(
        asked <= PACKET_MAX,
        "an ask at the lineage's bounds takes {asked} octets, over {PACKET_MAX}"
    );
    let answer = a
        .laptop
        .invites
        .inner()
        .answer_intro(&name, Some(params))
        .await
        .expect("the ask is answered");
    let answered = answer.len() + LINEAGE_OCTETS_MAX + LINEAGE_FRAMING;
    assert!(
        answered <= PACKET_MAX,
        "an answer at the lineage's bounds takes {answered} octets, over {PACKET_MAX}"
    );
}

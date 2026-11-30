//! Checkpoints through real nodes (docs/specs/channel.md, Checkpoints, The receiver): a receiver
//! (Carol) that is handed frames sealed by hand under bob's channel key, as a key holder would
//! seal them, and checkpoints signed by bob's device key; and, where the sender's own loop is the
//! point, a real sender (bob) whose frames and checkpoints a link carries to Carol.
//!
//! Every test that hands frames in at a clock of its own stops the node's maintenance pass, which
//! reads the real clock.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use futures::FutureExt;
use ndn_foundation_types::Name;
use ndn_security::Ed25519Signer;
use ndn_transport::{FaceId, SideClass, SideKind};
use parking_lot::Mutex;

use super::aead::FrameCipher;
use super::bar::IngressBar;
use super::carrier_kit::{Link, LinkConfig};
use super::channels::SendKey;
use super::checkpoint::{self, Record};
use super::config::ChannelConfig;
use super::control::Control;
use super::evidence::{ChannelEvidence, EvidenceKind};
use super::frame::{Header, open, seal};
use super::items::Items;
use super::limits::MESSAGE_DEFAULT;
use super::message::{MessageWriter, OutMessage};
use super::ring::frame_hash;
use super::rx::{Delivery, Dropped, RxStats};
use super::rx_tests::{Rig, eventually, rig_with, shared};
use super::sessions::{ChannelInfo, EndReason};
use super::verbs::{
    EmitOptions, GetNotice, GetOptions, Got, Live, LiveEnd, Select, StateNotices, Trust,
};
use super::wire::ChannelMode;
use crate::log::Alert;
use crate::node::Node;
use crate::node::tests::{space, world};
use crate::rt::Instant;
use crate::test_kit::n;

/// The faces of the cases: the link the sender's frames come over, and the one a key holder's do.
pub(super) const HONEST: u64 = 7;
pub(super) const HOLDER: u64 = 9;

/// A bar that remembers the faces it was asked to bar.
#[derive(Default)]
pub(super) struct Bars(pub(super) Mutex<Vec<u64>>);

impl IngressBar for Bars {
    fn bar(&self, ingress: u64) {
        self.0.lock().push(ingress);
    }
}

/// The name `/<letter>` as a Name TLV's value.
pub(super) fn name(i: u8) -> Vec<u8> {
    vec![0x08, 0x01, b'a' + i]
}

pub(super) fn path(i: u8) -> Name {
    n(&format!("/{}", (b'a' + i) as char))
}

pub(super) struct Ck {
    pub(super) rig: Rig,
    pub(super) link: Arc<Link>,
    pub(super) info: ChannelInfo,
    pub(super) send: SendKey,
    pub(super) cipher: FrameCipher,
    pub(super) bars: Arc<Bars>,
    pub(super) items: Items,
    /// Carol's space as a feed of its alerts: what [`Ck::alerts`] drains.
    pub(super) alerts_feed: Items,
    pub(super) mode: ChannelMode,
    pub(super) t0: Instant,
}

/// Bob sends, Carol receives: a channel of `mode` set up by the real ask over a carrier with a
/// stream (so bob's session announces 20 ms checkpoints), an `Items` of Carol's asking for
/// `opts`, Carol's space to read the alerts it raises, and bob's key to seal frames by hand.
pub(super) async fn ck(mode: ChannelMode, opts: GetOptions, cfg: LinkConfig) -> Ck {
    ck_with(mode, opts, cfg, ChannelConfig::default().checkpoint).await
}

/// [`ck`] with the senders' checkpoint period set to `period`.
pub(super) async fn ck_with(
    mode: ChannelMode,
    opts: GetOptions,
    cfg: LinkConfig,
    period: Duration,
) -> Ck {
    let rig = rig_with(
        world(&["/alice/laptop", "/bob/phone", "/carol/tablet"]).await,
        ChannelConfig { checkpoint: period },
    )
    .await;
    shared(&rig).await;
    for node in &rig.nodes {
        node.inner
            .chan
            .checkpoints_off
            .store(false, Ordering::SeqCst);
    }
    let link = Link::new(LinkConfig {
        datagram_capacity: 100_000,
        ..cfg
    });
    rig.nodes[1].attach_carrier(link.clone());
    let bars = Arc::new(Bars::default());
    rig.nodes[2].attach_bar(bars.clone());
    let heap = rig.nodes[2].space(&space()).expect("carol is a member");
    let alerts_feed = heap
        .get(
            Select::Prefix(Name::root()),
            GetOptions {
                kept: false,
                live: Live::Off,
                state: StateNotices::ALERTS,
                ..GetOptions::default()
            },
        )
        .expect("carol may read");
    let items = heap
        .get(
            Select::Prefix(Name::root()),
            GetOptions {
                kept: false,
                ..opts
            },
        )
        .expect("carol may read");
    let info = rig.nodes[2]
        .ask_channel_in(&space(), rig.nodes[1].name(), mode)
        .await
        .expect("bob is a writer");
    let send = rig.nodes[1]
        .inner
        .chan
        .channels
        .current(&space(), mode, 0)
        .expect("bob opened the channel when he answered");
    let session = rig.nodes[2].inner.chan.sessions.get(info.channel).unwrap();
    let cipher = FrameCipher::new(&send.frame_key, session.terms().aead);
    // What the ask queued on bob's stream is not a case of these tests.
    link.take_stream();
    Ck {
        rig,
        link,
        info,
        send,
        cipher,
        bars,
        items,
        alerts_feed,
        mode,
        t0: Instant::now(),
    }
}

pub(super) fn latest() -> GetOptions {
    GetOptions::default()
}

pub(super) fn verified() -> GetOptions {
    GetOptions {
        trust: Trust::Verified,
        ..GetOptions::default()
    }
}

impl Ck {
    pub(super) fn bob(&self) -> &Node {
        &self.rig.nodes[1]
    }

    pub(super) fn carol(&self) -> &Node {
        &self.rig.nodes[2]
    }

    pub(super) fn stats(&self) -> &RxStats {
        &self.carol().inner.chan.stats.rx
    }

    pub(super) fn pause_tick(&self) {
        self.carol()
            .inner
            .chan
            .tick_paused
            .store(true, Ordering::SeqCst);
    }

    /// The sequence the sender's next message takes: where this receiver's frames begin.
    pub(super) fn start(&self) -> u64 {
        self.carol()
            .inner
            .chan
            .sessions
            .get(self.info.channel)
            .unwrap()
            .terms()
            .seq
    }

    pub(super) fn at(&self, ms: u64) -> Instant {
        self.t0 + Duration::from_millis(ms)
    }

    pub(super) fn class(&self) -> SideClass {
        if self.mode == ChannelMode::Latest {
            SideClass::Datagram
        } else {
            SideClass::Stream
        }
    }

    /// A `DATA` frame of one message named `/<letter>` (id `letter + 1`), as a holder of the key
    /// seals one.
    pub(super) fn data(&self, seq0: u64, letter: u8, payload: &[u8]) -> Bytes {
        let mut w = MessageWriter::new(
            self.class(),
            self.info.channel,
            self.send.key_epoch as u8,
            seq0,
            1_200,
            1_200,
            MESSAGE_DEFAULT,
        )
        .unwrap();
        let octets = name(letter);
        let mut m = OutMessage::new(u64::from(letter) + 1, payload);
        m.name = Some(&octets);
        w.push(&m).unwrap();
        w.seal(&self.cipher).unwrap()
    }

    pub(super) fn control(&self, seq0: u64, control: Control) -> Bytes {
        let header = Header::new(
            SideClass::Stream,
            SideKind::Control,
            self.info.channel,
            self.send.key_epoch as u8,
            seq0,
            0,
        )
        .unwrap();
        seal(&self.cipher, &header, &control.encode().unwrap()).unwrap()
    }

    /// A checkpoint of `frames` over `[lo, hi)` at sequence `seq`, signed by `signer`, sealed under
    /// the channel's key.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn signed(
        &self,
        signer: &dyn ndn_security::Signer,
        epoch: u32,
        channel: u64,
        seq: u64,
        lo: u64,
        hi: u64,
        frames: &[&Bytes],
    ) -> Bytes {
        let mut entries: Vec<(u64, [u8; 16])> = frames
            .iter()
            .map(|f| (Header::decode(f).unwrap().seq0, frame_hash(f)))
            .collect();
        entries.sort_by_key(|(seq0, _)| *seq0);
        let record = checkpoint::sign(signer, channel, epoch, lo, hi, &entries).unwrap();
        let header = Header::new(
            SideClass::Stream,
            SideKind::Checkpoint,
            self.info.channel,
            self.send.key_epoch as u8,
            seq,
            0,
        )
        .unwrap();
        seal(&self.cipher, &header, &record).unwrap()
    }

    /// bob's checkpoint of `frames` over `[lo, hi)`.
    pub(super) fn checkpoint(&self, seq: u64, lo: u64, hi: u64, frames: &[&Bytes]) -> Bytes {
        self.signed(
            &*self.rig.nodes[1].inner.signer,
            self.send.key_epoch,
            self.info.channel,
            seq,
            lo,
            hi,
            frames,
        )
    }

    pub(super) async fn deliver(&self, frame: &Bytes, ingress: u64, now: Instant) -> Delivery {
        self.carol()
            .inner
            .chan_deliver(frame.clone(), ingress, now)
            .await
    }

    /// What the `Items` hold now, as `(path, payload)`.
    pub(super) fn got(&mut self) -> Vec<(Name, Vec<u8>)> {
        let mut buf: Vec<Got> = Vec::new();
        self.items.next_batch(&mut buf);
        buf.into_iter()
            .map(|g| (g.path, g.bytes.to_vec()))
            .collect()
    }

    /// The next notice of the `Items`, if one is queued.
    pub(super) fn notice(&mut self) -> Option<GetNotice> {
        match self.items.next().now_or_never() {
            Some(Some(Err(notice))) => Some(notice),
            Some(Some(Ok(got))) => panic!("an item where a notice was expected: {got:?}"),
            _ => None,
        }
    }

    /// The alerts Carol's space raised since the last call.
    pub(super) fn alerts(&mut self) -> Vec<Alert> {
        let mut out = Vec::new();
        while let Some(Some(Err(GetNotice::Alert(alert)))) = self.alerts_feed.next().now_or_never()
        {
            out.push(alert);
        }
        out
    }

    pub(super) fn evidence(&self) -> Vec<ChannelEvidence> {
        self.carol().channel_evidence()
    }

    pub(super) fn bars(&self) -> Vec<u64> {
        self.bars.0.lock().clone()
    }

    /// Whether Carol still holds the session.
    pub(super) fn session_held(&self) -> bool {
        self.carol()
            .inner
            .chan
            .sessions
            .get(self.info.channel)
            .is_some_and(|s| s.ended().is_none())
    }
}

impl Ck {
    /// The 32 octets of bob's key as Carol verifies checkpoints under.
    pub(super) fn public(&self) -> [u8; 32] {
        self.carol()
            .inner
            .chan
            .sessions
            .get(self.info.channel)
            .unwrap()
            .signer_public()
            .expect("carol found bob's certificate")
    }

    /// bob's key as Carol decoded it once for the session.
    pub(super) fn public_key(&self) -> ndn_security::Ed25519PublicKey {
        ndn_security::Ed25519PublicKey::from_bytes(&self.public()).expect("bob's key is a point")
    }

    /// The record a checkpoint frame carries, opened as a holder of the key opens it.
    pub(super) fn record_of(&self, frame: &Bytes) -> Record {
        let opened = open(&self.cipher, frame.clone(), 1 << 20).expect("a frame under the key");
        Record::decode(opened.plaintext()).expect("a checkpoint")
    }

    /// Hand over a frame the test expects to be taken as data.
    pub(super) async fn data_in(&self, frame: &Bytes, ingress: u64, ms: u64) {
        let got = self.deliver(frame, ingress, self.at(ms)).await;
        assert!(
            matches!(got, Delivery::Delivered { .. }),
            "a data frame was expected to be delivered, got {got:?}"
        );
    }

    /// Hand over a checkpoint the test expects to be read.
    pub(super) async fn checkpoint_in(&self, frame: &Bytes, ingress: u64, ms: u64) {
        let got = self.deliver(frame, ingress, self.at(ms)).await;
        assert_eq!(
            got,
            Delivery::Checkpoint,
            "a checkpoint was expected to be read"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forgery_by_a_key_holder_is_exposed_by_the_next_checkpoint_with_evidence_against_its_link()
 {
    let mut ck = ck(ChannelMode::Latest, latest(), LinkConfig::default()).await;
    ck.pause_tick();
    let s = ck.start();
    let g0 = ck.data(s, 0, b"one");
    let g1 = ck.data(s + 1, 1, b"two");
    let forged = ck.data(s + 2, 2, b"forged");
    ck.data_in(&g0, HONEST, 1).await;
    ck.data_in(&g1, HONEST, 2).await;
    ck.data_in(&forged, HOLDER, 3).await;

    // Inside the window all three are delivered, as the sender's: that is the stated trade.
    let delivered = ck.got();
    assert_eq!(
        delivered,
        vec![
            (path(0), b"one".to_vec()),
            (path(1), b"two".to_vec()),
            (path(2), b"forged".to_vec())
        ]
    );
    assert!(ck.evidence().is_empty() && ck.bars().is_empty() && ck.alerts().is_empty());

    // The next checkpoint lists what bob sent: the first two.
    let cp = ck.checkpoint(s + 3, s, s + 3, &[&g0, &g1]);
    let before = ck.carol().now();
    ck.checkpoint_in(&cp, HONEST, 22).await;
    let after = ck.carol().now();

    let evidence = ck.evidence();
    assert_eq!(evidence.len(), 1, "one frame is contradicted: {evidence:?}");
    let e = &evidence[0];
    assert_eq!(e.kind, EvidenceKind::Mismatch);
    assert_eq!(e.channel, ck.info.channel);
    assert_eq!(e.sender, *ck.bob().name());
    assert_eq!(e.key_epoch, ck.send.key_epoch);
    assert_eq!(e.seq0, s + 2);
    assert_eq!(e.frame, forged, "the octets accepted, as they came");
    assert_eq!(e.proof, cp, "the signed checkpoint that contradicts them");
    assert_eq!(
        e.ingress,
        FaceId(HOLDER),
        "the link the forgery came over, not the honest one"
    );
    assert!(
        before <= e.when && e.when <= after,
        "made when the checkpoint was read"
    );
    // A third party that holds the key can check the proof by the sender's key alone.
    let record = ck.record_of(&e.proof);
    assert!(record.verify(e.channel, e.key_epoch, &ck.public_key()));
    assert!(
        record.listed(e.seq0).next().is_none() && Header::decode(&e.frame).unwrap().seq0 == e.seq0,
        "the signed list holds no frame at the forged sequence"
    );

    assert_eq!(ck.bars(), vec![HOLDER], "only the forger's link is barred");
    assert_eq!(
        ck.alerts(),
        vec![Alert::ChannelForgery {
            writer: ck.bob().name().clone(),
            channel: ck.info.channel,
            slot: 0,
            key_epoch: ck.send.key_epoch,
            seq: s + 2,
            via: FaceId(HOLDER),
        }]
    );
    assert_eq!(
        ck.notice(),
        Some(GetNotice::Retracted {
            writer: ck.bob().name().clone(),
            slot: 0,
            from: s + 2,
            to: s + 2,
        })
    );
    assert_eq!(ck.stats().mismatches.get(), 1);
    assert!(
        ck.session_held(),
        "a forged frame does not end the session: the sender's stands"
    );

    // The layout round-trips, so evidence can be kept and shown.
    let octets = e.encode();
    assert_eq!(octets[0], 2, "version 2");
    assert_eq!(octets[1], 1, "kind Mismatch");
    assert_eq!(&octets[2..10], &ck.info.channel.to_be_bytes());
    assert_eq!(&octets[10..14], &ck.send.key_epoch.to_be_bytes());
    assert_eq!(&octets[14..22], &(s + 2).to_be_bytes());
    assert_eq!(&octets[22..30], &HOLDER.to_be_bytes());
    assert_eq!(&octets[30..38], &e.when.0.to_be_bytes());
    assert_eq!(ChannelEvidence::decode(&octets).unwrap(), *e);
    let mut cut = octets.to_vec();
    cut.pop();
    assert!(
        ChannelEvidence::decode(&cut).is_err(),
        "a truncated record is refused"
    );
    let mut longer = octets.to_vec();
    longer.push(0);
    assert!(
        ChannelEvidence::decode(&longer).is_err(),
        "octets left over are refused"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_keeps_the_last_64_pieces_of_evidence() {
    let ck = ck(ChannelMode::Latest, latest(), LinkConfig::default()).await;
    ck.pause_tick();
    let s = ck.start();
    // 70 forged frames, each contradicted by its own checkpoint.
    for i in 0..70u64 {
        let forged = ck.data(s + 2 * i, 0, &i.to_le_bytes());
        ck.data_in(&forged, HOLDER, 1 + i).await;
        let cp = ck.checkpoint(s + 2 * i + 1, s + 2 * i, s + 2 * i + 1, &[]);
        ck.checkpoint_in(&cp, HONEST, 1 + i).await;
    }
    let evidence = ck.evidence();
    assert_eq!(evidence.len(), 64);
    assert_eq!(evidence[0].seq0, s + 12, "the oldest six are gone");
    assert_eq!(evidence[63].seq0, s + 138, "the newest is last");
    assert!(
        evidence.windows(2).all(|w| w[0].seq0 < w[1].seq0),
        "oldest first"
    );
}

/// Let every task that can run, run.
pub(super) async fn settle() {
    for _ in 0..30 {
        tokio::task::yield_now().await;
    }
}

/// Whether `frame` is a checkpoint.
pub(super) fn is_checkpoint(frame: &Bytes) -> bool {
    Header::decode(frame).is_ok_and(|h| h.kind == SideKind::Checkpoint)
}

/// What an `Items` yielded, in order: items as `(path, payload)`, notices as they are.
type Event = Result<(Name, Vec<u8>), GetNotice>;

impl Ck {
    /// A data frame whose message names its id only (the name was bound earlier).
    pub(super) fn bare(&self, seq0: u64, letter: u8, payload: &[u8]) -> Bytes {
        let mut w = MessageWriter::new(
            self.class(),
            self.info.channel,
            self.send.key_epoch as u8,
            seq0,
            1_200,
            1_200,
            MESSAGE_DEFAULT,
        )
        .unwrap();
        w.push(&OutMessage::new(u64::from(letter) + 1, payload))
            .unwrap();
        w.seal(&self.cipher).unwrap()
    }

    /// Everything the `Items` hold, in order, items and notices alike.
    pub(super) fn events(&mut self) -> Vec<Event> {
        let mut out = Vec::new();
        while let Some(Some(item)) = self.items.next().now_or_never() {
            out.push(item.map(|g| (g.path, g.bytes.to_vec())));
        }
        out
    }

    /// Bob emits `payload` at `/<letter>` in the channel's mode, and the tasks run.
    pub(super) async fn emit(&self, i: u8, payload: &[u8]) {
        let opts = if self.mode == ChannelMode::Latest {
            EmitOptions::latest()
        } else {
            EmitOptions::reliable()
        };
        self.bob()
            .space(&space())
            .expect("bob holds the space")
            .emit(&path(i), Bytes::copy_from_slice(payload), opts)
            .await
            .expect("bob emits");
        settle().await;
    }

    /// Move the paused clock on by `ms` and let the tasks that woke run.
    pub(super) async fn advance(&self, ms: u64) {
        tokio::time::advance(Duration::from_millis(ms)).await;
        settle().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_relaying_another_senders_frames_alters_one_and_is_exposed_by_the_next_checkpoint()
{
    for holder_first in [true, false] {
        let mut ck = ck(ChannelMode::Latest, latest(), LinkConfig::default()).await;
        ck.pause_tick();
        let s = ck.start();
        let genuine = [
            ck.data(s, 0, b"one"),
            ck.data(s + 1, 1, b"two"),
            ck.data(s + 2, 2, b"three"),
        ];
        let altered = ck.data(s + 1, 1, b"altered");
        // The holder relays bob's frames over its link and replaces the second with its own.
        let relayed = [genuine[0].clone(), altered.clone(), genuine[2].clone()];
        let mut conflicts = 0;
        let order: [(&[Bytes; 3], u64); 2] = if holder_first {
            [(&relayed, HOLDER), (&genuine, HONEST)]
        } else {
            [(&genuine, HONEST), (&relayed, HOLDER)]
        };
        for (frames, ingress) in order {
            for frame in frames {
                if ck.deliver(frame, ingress, ck.at(5)).await == Delivery::Conflict {
                    conflicts += 1;
                }
            }
        }
        assert_eq!(
            conflicts, 1,
            "the altered frame (or the genuine one it replaced) is a conflict"
        );
        // What was delivered is whichever of the two came first.
        let second = if holder_first { "altered" } else { "two" };
        assert_eq!(
            ck.got(),
            vec![
                (path(0), b"one".to_vec()),
                (path(1), second.as_bytes().to_vec()),
                (path(2), b"three".to_vec())
            ]
        );
        // Before a checkpoint nothing says which of the two is the sender's: no link is barred,
        // no link is accused.
        let early = ck.evidence();
        assert_eq!(early.len(), 1, "{early:?}");
        assert_eq!(early[0].kind, EvidenceKind::Conflict);
        assert!(
            ck.bars().is_empty(),
            "no link is barred on a conflict alone"
        );
        assert!(
            ck.alerts().is_empty(),
            "no alert names a link before a checkpoint says whose frame is the forgery"
        );

        let cp = ck.checkpoint(s + 3, s, s + 3, &[&genuine[0], &genuine[1], &genuine[2]]);
        ck.checkpoint_in(&cp, HONEST, 25).await;

        let evidence = ck.evidence();
        let mismatch = evidence
            .iter()
            .find(|e| e.kind == EvidenceKind::Mismatch)
            .expect("the checkpoint contradicts the altered frame");
        assert_eq!(evidence.len(), 2);
        assert_eq!(mismatch.seq0, s + 1);
        assert_eq!(mismatch.frame, altered);
        assert_eq!(mismatch.proof, cp);
        assert_eq!(mismatch.ingress, FaceId(HOLDER));
        assert_eq!(
            ck.bars(),
            vec![HOLDER],
            "only the holder's link is barred, never the honest one"
        );
        assert_eq!(
            ck.alerts(),
            vec![Alert::ChannelForgery {
                writer: ck.bob().name().clone(),
                channel: ck.info.channel,
                slot: 0,
                key_epoch: ck.send.key_epoch,
                seq: s + 1,
                via: FaceId(HOLDER),
            }]
        );
        let notice = ck.notice();
        if holder_first {
            assert_eq!(
                notice,
                Some(GetNotice::Retracted {
                    writer: ck.bob().name().clone(),
                    slot: 0,
                    from: s + 1,
                    // The altered frame carries its own names, so it may have changed how what
                    // followed was read: the retraction runs to the highest sequence taken.
                    to: s + 2,
                }),
                "the altered item was delivered: it is retracted, what came before stays"
            );
        } else {
            assert_eq!(
                notice, None,
                "the altered frame was never delivered: nothing to retract"
            );
        }
        assert!(ck.session_held());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_frame_is_not_a_forgery() {
    for mode in [ChannelMode::Latest, ChannelMode::Reliable] {
        let mut ck = ck(mode, latest(), LinkConfig::default()).await;
        ck.pause_tick();
        let s = ck.start();
        let frames: Vec<Bytes> = (0..4u8)
            .map(|i| ck.data(s + u64::from(i), i, &[i]))
            .collect();
        // The second frame is lost on the way; the fourth has not been covered by a checkpoint yet.
        for i in [0usize, 2, 3] {
            ck.data_in(&frames[i], HONEST, 1 + i as u64).await;
        }
        // The checkpoint covers three of the four and lists all of them.
        let cp = ck.checkpoint(s + 4, s, s + 3, &[&frames[0], &frames[1], &frames[2]]);
        ck.checkpoint_in(&cp, HONEST, 22).await;

        assert!(
            ck.evidence().is_empty(),
            "{mode:?}: a lost frame is not evidence"
        );
        assert!(ck.bars().is_empty() && ck.alerts().is_empty());
        assert_eq!(ck.stats().mismatches.get(), 0);
        let events = ck.events();
        assert!(
            events
                .iter()
                .all(|e| !matches!(e, Err(GetNotice::Retracted { .. }))),
            "{mode:?}: nothing is retracted: {events:?}"
        );
        if mode == ChannelMode::Reliable {
            assert!(
                events.contains(&Err(GetNotice::Lagged { missed: 1 })),
                "the loss is visible to a Reliable reader as a gap: {events:?}"
            );
        }

        // The frame the checkpoint did not cover is not a mismatch of the next one either: it
        // is listed there.
        let cp2 = ck.checkpoint(s + 5, s + 3, s + 4, &[&frames[3]]);
        ck.checkpoint_in(&cp2, HONEST, 44).await;
        assert!(ck.evidence().is_empty() && ck.bars().is_empty());
        assert_eq!(ck.stats().mismatches.get(), 0);
        assert!(ck.session_held());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_frame_accepted_ahead_of_a_checkpoints_range_is_not_judged_by_it() {
    let ck = ck(ChannelMode::Latest, latest(), LinkConfig::default()).await;
    ck.pause_tick();
    let s = ck.start();
    let near = ck.data(s, 0, b"near");
    let ahead = ck.data(s + 5, 1, b"ahead");
    ck.data_in(&near, HONEST, 1).await;
    ck.data_in(&ahead, HONEST, 2).await;
    // A checkpoint whose range ends before the second frame says nothing of it, listed or not.
    let cp = ck.checkpoint(s + 6, s, s + 3, &[&near]);
    ck.checkpoint_in(&cp, HONEST, 22).await;
    assert!(ck.evidence().is_empty() && ck.bars().is_empty());
    assert_eq!(ck.stats().mismatches.get(), 0);
    // The checkpoint whose range reaches it does judge it: here it lists nothing at that sequence.
    let cp2 = ck.checkpoint(s + 7, s + 3, s + 6, &[]);
    ck.checkpoint_in(&cp2, HONEST, 44).await;
    let evidence = ck.evidence();
    assert_eq!(evidence.len(), 1);
    assert_eq!(evidence[0].seq0, s + 5);
    assert_eq!(evidence[0].frame, ahead);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_accepted_frames_at_one_sequence_with_different_hashes_conflict_at_once() {
    let mut ck = ck(ChannelMode::Latest, latest(), LinkConfig::default()).await;
    ck.pause_tick();
    let s = ck.start();
    let first = ck.data(s, 0, b"first");
    let second = ck.data(s, 0, b"second");
    assert_ne!(frame_hash(&first), frame_hash(&second));
    ck.data_in(&first, HONEST, 1).await;

    // No checkpoint is awaited: the second authentic frame at the sequence is a conflict now.
    let attempts = ck.stats().aead_attempts.get();
    assert_eq!(
        ck.deliver(&second, HOLDER, ck.at(2)).await,
        Delivery::Conflict
    );
    assert_eq!(ck.stats().aead_attempts.get(), attempts + 1);
    assert_eq!(ck.stats().conflicts.get(), 1);
    assert_eq!(
        ck.got(),
        vec![(path(0), b"first".to_vec())],
        "the first accepted wins and the second is not delivered"
    );
    let evidence = ck.evidence();
    assert_eq!(evidence.len(), 1);
    assert_eq!(evidence[0].kind, EvidenceKind::Conflict);
    assert_eq!(evidence[0].seq0, s);
    assert_eq!(evidence[0].frame, second, "the second frame");
    assert_eq!(evidence[0].proof, first, "set against the first");
    assert_eq!(evidence[0].ingress, FaceId(HOLDER));
    assert!(
        ck.bars().is_empty(),
        "which of the two is the sender's is not known yet"
    );
    assert_eq!(ck.notice(), None);

    // The same second frame again is a copy; garbage at the sequence costs a bounded number of
    // AEAD attempts, then comparisons.
    assert_eq!(
        ck.deliver(&second, HOLDER, ck.at(3)).await,
        Delivery::Dropped(Dropped::Replayed)
    );
    let attempts = ck.stats().aead_attempts.get();
    for i in 0..20usize {
        let mut junk = second.to_vec();
        let at = 20 + i;
        junk[at] ^= 0xff;
        let got = ck.deliver(&Bytes::from(junk), HOLDER, ck.at(4)).await;
        assert!(matches!(got, Delivery::Dropped(_)), "{got:?}");
    }
    assert_eq!(
        ck.stats().aead_attempts.get() - attempts,
        u64::from(super::verify::ATTEMPTS_PER_SEQ - 1),
        "20 distinct junk frames at a seen sequence cost the attempts the sequence has left"
    );

    // The checkpoint says the second was the sender's: the first, which was delivered, is the
    // forgery, and the face it came over is the one barred.
    let cp = ck.checkpoint(s + 1, s, s + 1, &[&second]);
    ck.checkpoint_in(&cp, HONEST, 22).await;
    let evidence = ck.evidence();
    assert_eq!(evidence.len(), 2);
    assert_eq!(evidence[1].kind, EvidenceKind::Mismatch);
    assert_eq!(evidence[1].frame, first);
    assert_eq!(evidence[1].ingress, FaceId(HONEST));
    assert_eq!(ck.bars(), vec![HONEST]);
    assert_eq!(
        ck.notice(),
        Some(GetNotice::Retracted {
            writer: ck.bob().name().clone(),
            slot: 0,
            from: s,
            to: s,
        })
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_frame_at_a_sequence_a_checkpoint_listed_is_a_mismatch_at_once() {
    let mut ck = ck(ChannelMode::Latest, latest(), LinkConfig::default()).await;
    ck.pause_tick();
    let s = ck.start();
    let genuine = ck.data(s, 0, b"genuine");
    let forged = ck.data(s, 0, b"forged");
    ck.data_in(&genuine, HONEST, 1).await;
    let cp = ck.checkpoint(s + 1, s, s + 1, &[&genuine]);
    ck.checkpoint_in(&cp, HONEST, 22).await;
    assert!(ck.evidence().is_empty());
    // Now the sender's signature already vouches for the frame at `s`: no waiting is needed.
    assert_eq!(
        ck.deliver(&forged, HOLDER, ck.at(30)).await,
        Delivery::Conflict
    );
    let evidence = ck.evidence();
    assert_eq!(evidence.len(), 1);
    assert_eq!(evidence[0].kind, EvidenceKind::Mismatch);
    assert_eq!(evidence[0].frame, forged);
    assert_eq!(
        evidence[0].proof, cp,
        "the signed checkpoint that listed the genuine frame"
    );
    assert_eq!(ck.bars(), vec![HOLDER]);
    assert_eq!(
        ck.alerts(),
        vec![Alert::ChannelForgery {
            writer: ck.bob().name().clone(),
            channel: ck.info.channel,
            slot: 0,
            key_epoch: ck.send.key_epoch,
            seq: s,
            via: FaceId(HOLDER),
        }]
    );
    assert_eq!(
        ck.got(),
        vec![(path(0), b"genuine".to_vec())],
        "the forged copy is never delivered"
    );
    assert_eq!(ck.notice(), None, "nothing delivered is contradicted");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn withholding_and_replacing_a_frame_is_a_mismatch() {
    let mut ck = ck(ChannelMode::Reliable, latest(), LinkConfig::default()).await;
    ck.pause_tick();
    let s = ck.start();
    let g0 = ck.data(s, 0, b"zero");
    let g1 = ck.data(s + 1, 1, b"one");
    let g2 = ck.data(s + 2, 2, b"two");
    let replacement = ck.data(s + 1, 1, b"replaced");
    // The holder drops the genuine second frame and delivers its own at the same sequence.
    ck.data_in(&g0, HONEST, 1).await;
    ck.data_in(&replacement, HOLDER, 2).await;
    ck.data_in(&g2, HONEST, 3).await;
    assert_eq!(
        ck.events(),
        vec![
            Ok((path(0), b"zero".to_vec())),
            Ok((path(1), b"replaced".to_vec())),
            Ok((path(2), b"two".to_vec())),
        ],
        "nothing looks missing: the replacement fills the sequence"
    );
    let cp = ck.checkpoint(s + 3, s, s + 3, &[&g0, &g1, &g2]);
    ck.checkpoint_in(&cp, HONEST, 25).await;
    let evidence = ck.evidence();
    assert_eq!(evidence.len(), 1);
    assert_eq!(evidence[0].kind, EvidenceKind::Mismatch);
    assert_eq!(evidence[0].frame, replacement);
    assert_eq!(evidence[0].ingress, FaceId(HOLDER));
    let record = ck.record_of(&evidence[0].proof);
    let listed: Vec<_> = record.listed(s + 1).collect();
    assert_eq!(
        listed,
        vec![&frame_hash(&g1)],
        "the signature lists another hash at the sequence"
    );
    assert_ne!(frame_hash(&replacement), frame_hash(&g1));
    assert_eq!(ck.bars(), vec![HOLDER]);
    assert_eq!(
        ck.notice(),
        Some(GetNotice::Retracted {
            writer: ck.bob().name().clone(),
            slot: 0,
            from: s + 1,
            to: s + 2, // the replacement carries a name: see the retraction of a rebinding frame
        })
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_checkpoint_the_sender_did_not_sign_is_refused_and_ends_the_session() {
    let mut ck = ck(ChannelMode::Latest, latest(), LinkConfig::default()).await;
    ck.pause_tick();
    let s = ck.start();
    let g0 = ck.data(s, 0, b"one");
    ck.data_in(&g0, HONEST, 1).await;
    // A key holder seals a checkpoint under its own device key: it opens, and it is not bob's.
    let holder = Ed25519Signer::from_seed(&[9; 32], "/carol/tablet/KEY/1".parse::<Name>().unwrap());
    let cp = ck.signed(
        &holder,
        ck.send.key_epoch,
        ck.info.channel,
        s + 1,
        s,
        s + 1,
        &[&g0],
    );
    let got = ck.deliver(&cp, HOLDER, ck.at(22)).await;
    assert!(
        matches!(got, Delivery::Ended(EndReason::BadCheckpoint { .. })),
        "{got:?}"
    );
    assert_eq!(ck.stats().bad_checkpoints.get(), 1);
    let evidence = ck.evidence();
    assert_eq!(evidence.len(), 1);
    assert_eq!(evidence[0].kind, EvidenceKind::BadCheckpoint);
    assert_eq!(evidence[0].frame, cp);
    assert!(evidence[0].proof.is_empty());
    assert_eq!(evidence[0].ingress, FaceId(HOLDER));
    assert_eq!(
        ck.bars(),
        vec![HOLDER],
        "the link that carried it is barred"
    );
    assert_eq!(
        ck.alerts(),
        vec![Alert::ChannelCheckpoint {
            writer: ck.bob().name().clone(),
            channel: ck.info.channel,
            slot: 0,
            key_epoch: ck.send.key_epoch,
            via: FaceId(HOLDER),
        }]
    );
    assert!(!ck.session_held(), "the session is dropped");
    let events = ck.events();
    assert_eq!(
        events[0],
        Ok((path(0), b"one".to_vec())),
        "what was delivered stays"
    );
    assert!(
        matches!(
            events.last(),
            Some(Err(GetNotice::LiveEnded(LiveEnd::Ended {
                reason: EndReason::BadCheckpoint { .. },
                ..
            })))
        ),
        "the Items are told why: {events:?}"
    );
    // Nothing more is taken from the dropped session, genuine or not.
    let g1 = ck.data(s + 1, 1, b"two");
    assert!(matches!(
        ck.deliver(&g1, HONEST, ck.at(30)).await,
        Delivery::Dropped(_)
    ));
    assert!(ck.got().is_empty());
}

/// A checkpoint bob's key made for another channel, key epoch or range is no checkpoint of this
/// one: the signature binds all three.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_checkpoint_re_sealed_for_another_channel_key_epoch_or_range_fails() {
    for what in [
        "another channel id",
        "another key epoch",
        "another range",
        "a flipped signature",
    ] {
        let ck = ck(ChannelMode::Latest, latest(), LinkConfig::default()).await;
        ck.pause_tick();
        let s = ck.start();
        let g0 = ck.data(s, 0, b"one");
        ck.data_in(&g0, HONEST, 1).await;
        let bob = &*ck.bob().inner.signer;
        let (epoch, channel) = (ck.send.key_epoch, ck.info.channel);
        let cp = match what {
            "another channel id" => ck.signed(bob, epoch, channel ^ 1, s + 1, s, s + 1, &[&g0]),
            "another key epoch" => ck.signed(bob, epoch + 1, channel, s + 1, s, s + 1, &[&g0]),
            "another range" => {
                // bob's genuine signature over [s, s + 1), moved onto [s, s + 2).
                let genuine =
                    checkpoint::sign(bob, channel, epoch, s, s + 1, &[(s, frame_hash(&g0))])
                        .unwrap();
                let signature: [u8; 64] = genuine[genuine.len() - 64..].try_into().unwrap();
                let record = checkpoint::sign_with(
                    |_| Some(signature),
                    channel,
                    epoch,
                    s,
                    s + 2,
                    &[(s, frame_hash(&g0))],
                )
                .unwrap();
                let header = Header::new(
                    SideClass::Stream,
                    SideKind::Checkpoint,
                    channel,
                    epoch as u8,
                    s + 1,
                    0,
                )
                .unwrap();
                seal(&ck.cipher, &header, &record).unwrap()
            }
            _ => {
                let genuine = ck.checkpoint(s + 1, s, s + 1, &[&g0]);
                let opened = open(&ck.cipher, genuine, 1 << 20).unwrap();
                let mut record = opened.plaintext().to_vec();
                // The signature is the last 64 octets before the padding.
                let at = record.iter().rposition(|b| *b != 0).unwrap();
                record[at] ^= 1;
                let header = Header::new(
                    SideClass::Stream,
                    SideKind::Checkpoint,
                    channel,
                    epoch as u8,
                    s + 1,
                    0,
                )
                .unwrap();
                seal(&ck.cipher, &header, &record).unwrap()
            }
        };
        let got = ck.deliver(&cp, HOLDER, ck.at(22)).await;
        assert!(
            matches!(got, Delivery::Ended(EndReason::BadCheckpoint { .. })),
            "{what}: {got:?}"
        );
        assert!(!ck.session_held(), "{what}");
        assert_eq!(ck.bars(), vec![HOLDER], "{what}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replayed_checkpoint_changes_nothing() {
    let mut ck = ck(ChannelMode::Latest, latest(), LinkConfig::default()).await;
    ck.pause_tick();
    let s = ck.start();
    let g0 = ck.data(s, 0, b"one");
    let g1 = ck.data(s + 1, 1, b"two");
    ck.data_in(&g0, HONEST, 1).await;
    ck.data_in(&g1, HONEST, 2).await;
    let cp1 = ck.checkpoint(s + 2, s, s + 2, &[&g0, &g1]);
    ck.checkpoint_in(&cp1, HONEST, 22).await;
    ck.got();

    // The frame itself, again, from any link: dropped before the AEAD.
    let (attempts, verified) = (
        ck.stats().aead_attempts.get(),
        ck.stats().checkpoints_verified.get(),
    );
    assert_eq!(
        ck.deliver(&cp1, HOLDER, ck.at(30)).await,
        Delivery::Dropped(Dropped::Replayed)
    );
    assert_eq!(ck.stats().aead_attempts.get(), attempts);
    assert_eq!(ck.stats().checkpoints_verified.get(), verified);
    assert!(ck.evidence().is_empty() && ck.bars().is_empty() && ck.alerts().is_empty());

    // A holder seals the same signed record again at a new sequence: it verifies, and it must
    // change nothing that a checkpoint with nothing new to cover changes. In particular it is not
    // the checkpoint a receiver that holds delivery for want of one is waiting for.
    let g2 = ck.data(s + 3, 2, b"three");
    let g3 = ck.data(s + 4, 3, b"four");
    ck.data_in(&g2, HONEST, 40).await;
    // The silence rule: a frame older than max(4 periods, 100 ms) that no verified checkpoint
    // covers makes the receiver hold what follows.
    assert_eq!(
        ck.deliver(&g3, HONEST, ck.at(200)).await,
        Delivery::Deferred
    );
    assert!(
        ck.carol()
            .inner
            .chan
            .rx
            .channel(ck.info.channel)
            .unwrap()
            .holding()
    );
    let record = ck.record_of(&cp1);
    let resealed = {
        let header = Header::new(
            SideClass::Stream,
            SideKind::Checkpoint,
            ck.info.channel,
            ck.send.key_epoch as u8,
            s + 10,
            0,
        )
        .unwrap();
        let opened = open(&ck.cipher, cp1.clone(), 1 << 20).unwrap();
        assert_eq!(record.lo, s);
        seal(&ck.cipher, &header, opened.plaintext()).unwrap()
    };
    ck.checkpoint_in(&resealed, HOLDER, 210).await;
    assert!(
        ck.carol()
            .inner
            .chan
            .rx
            .channel(ck.info.channel)
            .unwrap()
            .holding(),
        "an old checkpoint, sealed again, does not lift the hold"
    );
    assert!(
        ck.got().iter().all(|(p, _)| *p != path(3)),
        "the held frame is still held"
    );
    assert!(ck.evidence().is_empty() && ck.bars().is_empty());

    // The checkpoint that covers the new frames lifts it.
    let cp2 = ck.checkpoint(s + 5, s + 2, s + 5, &[&g2, &g3]);
    ck.checkpoint_in(&cp2, HONEST, 220).await;
    assert!(
        !ck.carol()
            .inner
            .chan
            .rx
            .channel(ck.info.channel)
            .unwrap()
            .holding()
    );
    assert!(ck.got().iter().any(|(p, b)| *p == path(3) && b == b"four"));
    assert!(ck.evidence().is_empty());
}

// ---- the residuals of docs/specs/channel.md §13.12 ---------------------------------------------

/// Residual 1: a reader of a sealed space seals a `DATA` frame under the key: a `Prompt` receiver
/// takes it as the sender's until a checkpoint, a `Verified` one never does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reader_forging_a_data_frame_is_exposed_and_never_reaches_a_verified_reader() {
    let mut ck = ck(ChannelMode::Latest, latest(), LinkConfig::default()).await;
    ck.pause_tick();
    let mut verified_items = ck
        .carol()
        .space(&space())
        .unwrap()
        .get(
            Select::Prefix(Name::root()),
            GetOptions {
                kept: false,
                ..verified()
            },
        )
        .expect("a verified reader of a channel with checkpoints");
    let s = ck.start();
    let genuine = ck.data(s, 0, b"genuine");
    let forged = ck.data(s + 1, 1, b"a reader wrote this");
    ck.data_in(&genuine, HONEST, 1).await;
    ck.data_in(&forged, HOLDER, 2).await;
    let mut now = vec![];
    verified_items.next_batch(&mut now);
    assert!(
        now.is_empty(),
        "a verified reader is given nothing before a checkpoint lists it"
    );
    assert_eq!(
        ck.got(),
        vec![
            (path(0), b"genuine".to_vec()),
            (path(1), b"a reader wrote this".to_vec())
        ],
        "a prompt reader takes both as the sender's: the stated window"
    );

    let cp = ck.checkpoint(s + 2, s, s + 2, &[&genuine]);
    ck.checkpoint_in(&cp, HONEST, 22).await;
    let mut then = vec![];
    verified_items.next_batch(&mut then);
    assert_eq!(
        then.iter().map(|g| g.bytes.to_vec()).collect::<Vec<_>>(),
        vec![b"genuine".to_vec()],
        "only what the sender's signature lists reaches a verified reader"
    );
    assert_eq!(ck.evidence().len(), 1);
    assert_eq!(ck.evidence()[0].frame, forged);
    assert_eq!(ck.bars(), vec![HOLDER]);
    assert_eq!(
        ck.notice(),
        Some(GetNotice::Retracted {
            writer: ck.bob().name().clone(),
            slot: 0,
            from: s + 1,
            to: s + 1,
        })
    );
    verified_items.next_batch(&mut then);
    assert_eq!(then.len(), 1, "the forged item never arrives later either");
}

/// Residual 2: captured plaintext sealed again under a new sequence is delivered as newer in
/// `Latest`; an exact repeat is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn captured_content_sealed_again_at_a_new_sequence_is_exposed() {
    let mut ck = ck(ChannelMode::Latest, latest(), LinkConfig::default()).await;
    ck.pause_tick();
    let s = ck.start();
    let g0 = ck.data(s, 0, b"old value");
    let g1 = ck.data(s + 1, 1, b"other");
    ck.data_in(&g0, HONEST, 1).await;
    ck.data_in(&g1, HONEST, 2).await;
    ck.got();
    // The holder repeats the frame exactly: dropped before the AEAD.
    let attempts = ck.stats().aead_attempts.get();
    assert_eq!(
        ck.deliver(&g0, HOLDER, ck.at(3)).await,
        Delivery::Dropped(Dropped::Replayed)
    );
    assert_eq!(ck.stats().aead_attempts.get(), attempts);
    // It seals the same plaintext at a sequence the sender has not used.
    let again = ck.data(s + 4, 0, b"old value");
    ck.data_in(&again, HOLDER, 4).await;
    assert_eq!(
        ck.got(),
        vec![(path(0), b"old value".to_vec())],
        "old content, delivered as new: the window"
    );
    // The sender's frames are s, s + 1 and (not seen here) s + 2, s + 3; none at s + 4... whose
    // sequence the next checkpoint covers.
    let cp = ck.checkpoint(s + 6, s, s + 6, &[&g0, &g1]);
    ck.checkpoint_in(&cp, HONEST, 25).await;
    let evidence = ck.evidence();
    assert_eq!(evidence.len(), 1);
    assert_eq!(evidence[0].seq0, s + 4);
    assert_eq!(evidence[0].frame, again);
    assert_eq!(evidence[0].ingress, FaceId(HOLDER));
    assert_eq!(ck.bars(), vec![HOLDER]);
    assert_eq!(
        ck.notice(),
        Some(GetNotice::Retracted {
            writer: ck.bob().name().clone(),
            slot: 0,
            from: s + 4,
            to: s + 4,
        })
    );
}

/// Residual 3: a forged `END` ends nothing by itself; the sender's own is held until a checkpoint
/// lists it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_end_ends_the_session_only_once_a_checkpoint_lists_it() {
    let mut ck = ck(ChannelMode::Reliable, latest(), LinkConfig::default()).await;
    ck.pause_tick();
    let s = ck.start();
    let g0 = ck.data(s, 0, b"zero");
    let forged_end = ck.control(s + 1, Control::End);
    let g2 = ck.data(s + 2, 2, b"two");
    ck.data_in(&g0, HONEST, 1).await;
    assert_eq!(
        ck.deliver(&forged_end, HOLDER, ck.at(2)).await,
        Delivery::Control
    );
    assert!(
        ck.session_held(),
        "an END a key holder sealed does not end the session"
    );
    ck.data_in(&g2, HONEST, 3).await;
    assert_eq!(
        ck.events(),
        vec![
            Ok((path(0), b"zero".to_vec())),
            Ok((path(2), b"two".to_vec()))
        ],
        "the stream goes on after the forged END"
    );

    // The checkpoint lists the data and no END: the END is exposed.
    let cp = ck.checkpoint(s + 3, s, s + 3, &[&g0, &g2]);
    ck.checkpoint_in(&cp, HONEST, 25).await;
    assert!(ck.session_held());
    let evidence = ck.evidence();
    assert_eq!(evidence.len(), 1);
    assert_eq!(evidence[0].frame, forged_end);
    assert_eq!(evidence[0].ingress, FaceId(HOLDER));
    assert_eq!(ck.bars(), vec![HOLDER]);
    assert_eq!(
        ck.notice(),
        Some(GetNotice::Retracted {
            writer: ck.bob().name().clone(),
            slot: 0,
            from: s + 1,
            to: s + 2,
        }),
        "a contradicted record may have changed what followed it: the range runs to the highest sequence taken"
    );

    // The sender's own END is believed once its signature lists it.
    let end = ck.control(s + 4, Control::End);
    assert_eq!(ck.deliver(&end, HONEST, ck.at(30)).await, Delivery::Control);
    assert!(ck.session_held(), "held until a checkpoint lists it");
    assert_eq!(ck.notice(), None);
    let cp2 = ck.checkpoint(s + 5, s + 3, s + 5, &[&end]);
    assert_eq!(
        ck.deliver(&cp2, HONEST, ck.at(40)).await,
        Delivery::Ended(EndReason::Closed)
    );
    assert!(!ck.session_held());
    assert_eq!(
        ck.notice(),
        Some(GetNotice::LiveEnded(LiveEnd::Ended {
            writer: ck.bob().name().clone(),
            reason: EndReason::Closed,
        }))
    );
}

/// Residual 4: a holder drops frames of a `Reliable` channel. The gap is visible where it is, at
/// the next frame or at the checkpoint that follows (which takes a sequence too), and is not
/// forgery.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn withholding_frames_of_a_reliable_channel_shows_as_a_gap_not_as_forgery() {
    // A frame in the middle is dropped.
    let mut ck = ck(ChannelMode::Reliable, latest(), LinkConfig::default()).await;
    ck.pause_tick();
    let s = ck.start();
    let frames: Vec<Bytes> = (0..3u8)
        .map(|i| ck.data(s + u64::from(i), i, &[i]))
        .collect();
    ck.data_in(&frames[0], HONEST, 1).await;
    ck.data_in(&frames[2], HONEST, 3).await;
    let cp = ck.checkpoint(s + 3, s, s + 3, &[&frames[0], &frames[1], &frames[2]]);
    ck.checkpoint_in(&cp, HONEST, 25).await;
    assert_eq!(
        ck.events(),
        vec![
            Ok((path(0), vec![0])),
            Err(GetNotice::Lagged { missed: 1 }),
            Ok((path(2), vec![2])),
        ],
        "the missing frame is reported in its place"
    );
    assert!(ck.evidence().is_empty() && ck.bars().is_empty() && ck.alerts().is_empty());
    assert_eq!(ck.stats().mismatches.get(), 0);
    drop(ck);

    // The last frames are dropped: the checkpoint that follows shows where they were.
    let mut ck = ck_reliable().await;
    let s = ck.start();
    let frames: Vec<Bytes> = (0..3u8)
        .map(|i| ck.data(s + u64::from(i), i, &[i]))
        .collect();
    ck.data_in(&frames[0], HONEST, 1).await;
    let cp = ck.checkpoint(s + 3, s, s + 3, &[&frames[0], &frames[1], &frames[2]]);
    ck.checkpoint_in(&cp, HONEST, 25).await;
    assert_eq!(
        ck.events(),
        vec![Ok((path(0), vec![0])), Err(GetNotice::Lagged { missed: 2 })],
        "the checkpoint's own sequence shows that two frames before it never came"
    );
    assert!(ck.evidence().is_empty() && ck.bars().is_empty());
}

async fn ck_reliable() -> Ck {
    let ck = ck(ChannelMode::Reliable, latest(), LinkConfig::default()).await;
    ck.pause_tick();
    ck
}

/// Residual 5: a forged `BIND` or a forged `NAMED` message renames an id; a forged `UNBIND` drops
/// one. The checkpoint exposes the frame, and the table the receiver reads by goes back to what
/// the session said; the sender is asked again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_rename_is_exposed_and_the_name_table_resets_and_asks_again() {
    for what in ["BIND", "NAMED", "UNBIND"] {
        let mut ck = ck(ChannelMode::Latest, latest(), LinkConfig::default()).await;
        ck.pause_tick();
        let s = ck.start();
        // The sender names id 1 `/a`; a bare message of the id is `/a`'s.
        let bound = ck.data(s, 0, b"bound");
        ck.data_in(&bound, HONEST, 1).await;
        let bare = ck.bare(s + 1, 0, b"under /a");
        ck.data_in(&bare, HONEST, 2).await;
        assert_eq!(
            ck.got(),
            vec![(path(0), b"under /a".to_vec())],
            "Latest keeps the newest message of a name"
        );

        let forged = match what {
            "BIND" => ck.control(
                s + 2,
                Control::Bind {
                    id: 1,
                    name: Bytes::from(name(25)),
                },
            ),
            "NAMED" => {
                // The same id, named `/z` by a message of its own.
                let mut w = MessageWriter::new(
                    ck.class(),
                    ck.info.channel,
                    ck.send.key_epoch as u8,
                    s + 2,
                    1_200,
                    1_200,
                    MESSAGE_DEFAULT,
                )
                .unwrap();
                let octets = name(25);
                let mut m = OutMessage::new(1, b"renamed");
                m.name = Some(&octets);
                w.push(&m).unwrap();
                w.seal(&ck.cipher).unwrap()
            }
            _ => ck.control(s + 2, Control::Unbind { id: 1 }),
        };
        ck.deliver(&forged, HOLDER, ck.at(3)).await;
        let bare2 = ck.bare(s + 3, 0, b"after the forgery");
        ck.data_in(&bare2, HONEST, 4).await;
        let read = ck.got();
        match what {
            "UNBIND" => assert!(
                read.is_empty(),
                "{what}: the id is unbound for the receiver, the bare message waits for a bind: {read:?}"
            ),
            _ => assert!(
                read.iter().any(|(p, _)| *p == path(25)),
                "{what}: the forged name is read by: {read:?}"
            ),
        }

        // The checkpoint lists what the sender sent: not the forged frame.
        let cp = ck.checkpoint(s + 4, s, s + 4, &[&bound, &bare, &bare2]);
        let asks = ck.stats().epoch_asks.get();
        ck.checkpoint_in(&cp, HONEST, 25).await;
        let evidence = ck.evidence();
        assert_eq!(evidence.len(), 1, "{what}: {evidence:?}");
        assert_eq!(evidence[0].frame, forged);
        assert_eq!(evidence[0].ingress, FaceId(HOLDER));
        assert_eq!(ck.bars(), vec![HOLDER], "{what}");
        assert_eq!(
            ck.stats().resets.get(),
            1,
            "{what}: the name table went back to the session's"
        );
        eventually("the sender is asked again", || {
            ck.stats().epoch_asks.get() > asks
        })
        .await;
        let notice = ck.notice();
        assert!(
            matches!(&notice, Some(GetNotice::Retracted { from, .. }) if *from == s + 2),
            "{what}: {notice:?}"
        );
        // What the forged frame bound is gone: a bare message of the id is not the forged name's.
        let bare3 = ck.bare(s + 5, 0, b"later");
        ck.deliver(&bare3, HONEST, ck.at(30)).await;
        assert!(
            ck.got().iter().all(|(p, _)| *p != path(25)),
            "{what}: a bare message after the exposure was read under the forged name"
        );
    }
}

// ---- a real sender, a lossy carrier, and the clock -------------------------------------------

/// Checkpoints that are lost, duplicated and overtaken, and data frames that are lost, duplicated
/// and reordered, produce no evidence: neither loss nor repetition is forgery.
#[tokio::test(flavor = "current_thread")]
async fn checkpoints_under_loss_duplication_and_reorder() {
    let mut ck = ck(
        ChannelMode::Latest,
        latest(),
        LinkConfig {
            seed: 7,
            loss: 200,
            duplicate: 100,
            reorder: 300,
            ..LinkConfig::default()
        },
    )
    .await;
    ck.pause_tick();
    tokio::time::pause();
    let (mut seen, mut lost, mut overtaken, mut doubled) = (0u32, 0u32, 0u32, 0u32);
    let mut late: Option<Bytes> = None;
    let mut all = Vec::new();
    for round in 0..80u32 {
        for k in 0..6u32 {
            let n = round * 6 + k;
            ck.emit((n % 5) as u8, &n.to_le_bytes()).await;
        }
        ck.advance(25).await;
        let stream = ck.link.take_stream();
        for datagram in ck.link.take_datagrams() {
            ck.deliver(&datagram, HONEST, Instant::now()).await;
        }
        for frame in stream {
            if !is_checkpoint(&frame) {
                ck.deliver(&frame, HONEST, Instant::now()).await;
                continue;
            }
            seen += 1;
            match seen % 5 {
                0 => {
                    // Lost.
                    lost += 1;
                    continue;
                }
                2 => {
                    // Overtaken: it arrives after the next one.
                    overtaken += 1;
                    late = Some(frame);
                    continue;
                }
                _ => {}
            }
            assert_eq!(
                ck.deliver(&frame, HONEST, Instant::now()).await,
                Delivery::Checkpoint
            );
            // And again: a duplicate is dropped before the AEAD.
            doubled += 1;
            assert_eq!(
                ck.deliver(&frame, HONEST, Instant::now()).await,
                Delivery::Dropped(Dropped::Replayed)
            );
            if let Some(old) = late.take() {
                assert_eq!(
                    ck.deliver(&old, HONEST, Instant::now()).await,
                    Delivery::Checkpoint,
                    "an overtaken checkpoint is read, and harmless"
                );
            }
        }
        all.extend(ck.events());
    }

    let link = ck.link.stats();
    assert!(
        link.lost > 0 && link.duplicated > 0 && link.reordered > 0,
        "the link misbehaved: {link:?}"
    );
    assert!(
        lost > 3 && overtaken > 3 && doubled > 20,
        "{lost} {overtaken} {doubled}"
    );
    assert!(
        ck.stats().checkpoints_verified.get() > 30,
        "checkpoints were verified: {}",
        ck.stats().checkpoints_verified.get()
    );
    assert_eq!(ck.stats().mismatches.get(), 0, "no frame was contradicted");
    assert_eq!(ck.stats().conflicts.get(), 0);
    assert!(ck.evidence().is_empty(), "{:?}", ck.evidence());
    assert!(ck.bars().is_empty() && ck.alerts().is_empty());
    assert!(
        all.iter()
            .all(|e| !matches!(e, Err(GetNotice::Retracted { .. }))),
        "nothing was retracted"
    );
    assert!(
        all.iter().filter(|e| e.is_ok()).count() > 100,
        "data was delivered throughout"
    );
    assert!(ck.stats().replayed.get() > 0);
    assert!(ck.session_held());
}

/// What a forged frame costs between being delivered and being exposed, with the sender's real
/// loop and a stream that takes `DELAY_MS` to carry a checkpoint: it is exposed by the first
/// checkpoint written after it, at most `period + delay + epsilon` after the frame arrived.
async fn window(period_ms: u64) {
    const DELAY_MS: u64 = 1;
    let period = Duration::from_millis(period_ms);
    let ck = ck_with(ChannelMode::Latest, latest(), LinkConfig::default(), period).await;
    ck.pause_tick();
    tokio::time::pause();
    assert_eq!(
        ck.info.checkpoint,
        Some(period),
        "the session carries the period"
    );
    let stated = ck
        .info
        .detection_window(Duration::from_millis(DELAY_MS))
        .unwrap();
    assert_eq!(
        stated,
        period + Duration::from_millis(DELAY_MS) + super::config::VERIFY_EPSILON
    );

    // The records the setup sent armed the sender's timer: let that checkpoint go (not delivered:
    // what it covers is not this case) so the case starts with the sender quiet.
    ck.advance(period_ms + 5).await;
    ck.link.take_stream();
    ck.link.take_datagrams();
    ck.start();
    // t = 0: bob sends his first message; it reaches Carol.
    ck.emit(0, b"first").await;
    for d in ck.link.take_datagrams() {
        ck.deliver(&d, HONEST, Instant::now()).await;
    }
    // t = 1 ms: bob sends his second; a holder withholds it and delivers its own at the same
    // sequence.
    ck.advance(1).await;
    ck.emit(1, b"second").await;
    let withheld = ck.link.take_datagrams();
    assert_eq!(withheld.len(), 1);
    // The first message of a name is preceded by the records that bind it: its sequence is not
    // `s + 1`.
    let seq1 = Header::decode(&withheld[0]).unwrap().seq0;
    let forged = ck.data(seq1, 1, b"forged");
    let taken = ck.deliver(&forged, HOLDER, Instant::now()).await;
    assert!(matches!(taken, Delivery::Delivered { .. }), "{taken:?}");
    let forged_at = 1u64;
    assert!(ck.evidence().is_empty());

    // Time passes one millisecond at a time; what bob's stream carries reaches Carol
    // `DELAY_MS` later.
    let mut in_flight: Vec<(u64, Bytes)> = Vec::new();
    let mut now = forged_at;
    let mut exposed = None;
    while now < forged_at + 4 * period_ms + 10 {
        ck.advance(1).await;
        now += 1;
        for frame in ck.link.take_stream() {
            in_flight.push((now + DELAY_MS, frame));
        }
        let (ready, waiting): (Vec<_>, Vec<_>) =
            in_flight.drain(..).partition(|(at, _)| *at <= now);
        in_flight = waiting;
        for (_, frame) in ready {
            ck.deliver(&frame, HONEST, Instant::now()).await;
        }
        if !ck.evidence().is_empty() {
            exposed = Some(now);
            break;
        }
    }
    let exposed = exposed.expect("the forgery was exposed");
    let waited = exposed - forged_at;
    let limit = stated.as_millis() as u64;
    assert!(
        waited <= limit,
        "period {period_ms} ms: exposed {waited} ms after the forged frame, the stated window is {limit} ms"
    );
    assert!(
        exposed >= period_ms,
        "period {period_ms} ms: the checkpoint is written one period after the first frame, not per frame (exposed at {exposed} ms)"
    );
    let evidence = ck.evidence();
    assert_eq!(evidence.len(), 1);
    assert_eq!(evidence[0].frame, forged);
    assert_eq!(evidence[0].ingress, FaceId(HOLDER));
    assert_eq!(ck.bars(), vec![HOLDER]);
}

#[tokio::test(flavor = "current_thread")]
async fn the_detection_window_is_the_stated_one() {
    window(20).await;
}

#[tokio::test(flavor = "current_thread")]
async fn the_detection_window_follows_a_configured_period_of_100_ms() {
    window(100).await;
}

#[tokio::test(flavor = "current_thread")]
async fn the_detection_window_follows_a_configured_period_of_1_ms() {
    window(1).await;
}

/// Under a flood of frames the sender signs at most once a period; each signature covers what was
/// sent since the last.
#[tokio::test(flavor = "current_thread")]
async fn a_flood_of_frames_costs_one_signature_per_period() {
    let ck = ck(ChannelMode::Latest, latest(), LinkConfig::default()).await;
    ck.pause_tick();
    tokio::time::pause();
    let signed = || ck.bob().inner.chan.tx.stats.checkpoints.get();
    let before = signed();
    let (mut written, mut frames) = (Vec::new(), 0usize);
    for ms in 0..600u64 {
        ck.emit((ms % 5) as u8, &ms.to_le_bytes()).await;
        ck.emit(((ms + 1) % 5) as u8, &ms.to_le_bytes()).await;
        ck.advance(1).await;
        frames += ck.link.take_datagrams().len();
        for frame in ck.link.take_stream() {
            if is_checkpoint(&frame) {
                written.push(ms);
            }
        }
    }
    assert!(frames > 500, "the flood was {frames} frames");
    assert!(
        written.windows(2).all(|w| w[1] - w[0] >= 20),
        "a checkpoint is written at most once a period: {written:?}"
    );
    assert!(
        (28..=31).contains(&written.len()),
        "600 ms at a 20 ms period is about 30 checkpoints, not one per frame: {}",
        written.len()
    );
    assert_eq!(
        signed() - before,
        written.len() as u64,
        "one signature for each checkpoint on the link"
    );
}

/// A `Reliable` sender cuts its stream by what it wrote, not only by the period, **whatever the
/// clock says**: after `CHECKPOINT_OCTETS` of frames written since the last checkpoint one is
/// queued behind what waits, with no half-period spacing (that is for the period's timer: a
/// receiver holds, and then ends the session, for what it accepted with no checkpoint, whatever
/// the time, channel.md §15.7, and a spacing in time lets a sender at the link's rate pass that
/// bound). One signature for each bound's worth of octets sent: bounded by the traffic, not by
/// the clock. The clock is paused and never moved after the start.
#[tokio::test(flavor = "current_thread")]
async fn a_reliable_burst_is_cut_by_a_checkpoint_every_so_many_octets_not_only_every_period() {
    use super::tx::CHECKPOINT_OCTETS;
    let ck = ck(ChannelMode::Reliable, latest(), LinkConfig::default()).await;
    ck.pause_tick();
    tokio::time::pause();
    // The records the setup sent armed the sender's timer: let that checkpoint go (the clock
    // jumps the whole step, so the checkpoint is queued at its end), and then half a period
    // more pass, so the case starts with the sender quiet, the period's timer stopped and the
    // last checkpoint more than half a period back.
    ck.advance(25).await;
    ck.advance(15).await;
    ck.link.take_stream();
    ck.link.take_datagrams();
    let message = vec![7u8; 64 << 10];
    let burst = |octets: usize| octets.div_ceil(message.len());
    // Emit `n` messages, one at a time with the link taken empty after each: the checkpoints
    // that went out, and the octets of messages sent so far.
    async fn send(ck: &Ck, message: &[u8], n: usize) -> usize {
        let mut checkpoints = 0;
        for _ in 0..n {
            ck.emit(0, message).await;
            checkpoints += ck
                .link
                .take_stream()
                .iter()
                .filter(|f| is_checkpoint(f))
                .count();
        }
        checkpoints
    }
    // Under the bound: no checkpoint, the clock has not moved.
    let under = burst(CHECKPOINT_OCTETS) - 2;
    let checkpoints = send(&ck, &message, under).await;
    assert_eq!(
        checkpoints,
        0,
        "{} octets of messages are under the bound: no checkpoint before the period",
        under * message.len()
    );
    // Over it: one is queued behind the messages, with no time passed.
    let checkpoints = send(&ck, &message, 3).await;
    assert_eq!(
        checkpoints,
        1,
        "{} octets of messages went with no checkpoint when {CHECKPOINT_OCTETS} had passed",
        (under + 3) * message.len()
    );
    // Three bounds' worth more, the clock where it was: one checkpoint for each, none of them
    // waiting for half a period.
    let more = burst(3 * CHECKPOINT_OCTETS);
    let checkpoints = send(&ck, &message, more).await;
    assert!(
        (3..=4).contains(&checkpoints),
        "{} octets with the clock still: {checkpoints} checkpoints (one for each \
         {CHECKPOINT_OCTETS} written, the clock not moved)",
        more * message.len()
    );
}

/// The period's timer and an idle channel's liveness never get a sender more than two signatures
/// a period (docs/specs/channel.md §15.3, §15.9: the receiver's own bucket verifies two a
/// period; rule L5). A burst of small messages that goes on for 400 ms at a 20 ms period, with
/// the period's timer firing every third millisecond: the time-triggered checkpoints are never
/// closer than half a period, so no window of one period holds three. (What a burst writes
/// between them is far under what asks for a checkpoint by itself, `CHECKPOINT_OCTETS`.)
#[tokio::test(flavor = "current_thread")]
async fn a_sustained_burst_never_has_three_checkpoints_in_one_period() {
    let ck = ck(ChannelMode::Reliable, latest(), LinkConfig::default()).await;
    ck.pause_tick();
    tokio::time::pause();
    let tx = ck
        .bob()
        .inner
        .chan
        .tx
        .get(&space(), ChannelMode::Reliable, 0)
        .expect("bob's channel");
    let period = tx.checkpoint_period().expect("bob checkpoints").as_millis() as u64;
    assert_eq!(period, 20);
    ck.advance(25).await;
    ck.advance(15).await;
    ck.link.take_stream();
    ck.link.take_datagrams();
    // Small messages: what a burst writes between two time-triggered checkpoints is far under
    // the octets and frames that ask for one by themselves.
    let message = vec![7u8; 1 << 10];
    let mut written: Vec<u64> = Vec::new();
    for ms in 0..400u64 {
        for _ in 0..10 {
            ck.emit(0, &message).await;
            for frame in ck.link.take_stream() {
                if is_checkpoint(&frame) {
                    written.push(ms);
                }
            }
        }
        if ms % 3 == 0 {
            // The period's timer fires.
            tx.checkpoint_due(Instant::now());
            settle().await;
            for frame in ck.link.take_stream() {
                if is_checkpoint(&frame) {
                    written.push(ms);
                }
            }
        }
        ck.advance(1).await;
    }
    assert!(
        written.len() >= 30,
        "400 ms of a burst is checkpointed about every half period: {written:?}"
    );
    for w in written.windows(3) {
        assert!(
            w[2] - w[0] >= period,
            "three checkpoints written within one period ({period} ms): {w:?} of {written:?}"
        );
    }
}

/// Move the paused clock on by `ms` and **do not yield**: the sender's tasks (its period timer, its
/// stream writer) stay where they are until the test awaits. `tokio::time::advance` moves the
/// clock before its single yield, and polling it once is enough to move it.
fn step(ms: u64) {
    let _ = tokio::time::advance(Duration::from_millis(ms)).now_or_never();
}

/// A checkpoint waits in the stream's FIFO at most one at a time (the exceptions are an `END`'s
/// and a fragmented message's own, queued with the message): whatever asks for one (the period's
/// timer, the octets and frames written) is told to wait while one is queued, and what is
/// written after the one that waited asks again. Observed as the count queued, which never
/// passes one, and on the stream, where two checkpoints are never adjacent (two queued at once
/// would be written one after the other).
///
/// The clock is tokio's, paused: the sender's period timer (a real 20 ms sleep otherwise, which a
/// loaded machine lets fire while the stream's task runs, queueing a second checkpoint the test
/// does not mean to count) fires only when the test moves the clock and awaits, and every step the
/// test takes is a whole number of milliseconds of the clock it moves itself.
#[tokio::test(flavor = "current_thread")]
async fn two_checkpoints_are_never_queued_at_once() {
    use super::tx::CHECKPOINT_OCTETS;
    let ck = ck(ChannelMode::Reliable, latest(), LinkConfig::default()).await;
    ck.pause_tick();
    tokio::time::pause();
    let tx = ck
        .bob()
        .inner
        .chan
        .tx
        .get(&space(), ChannelMode::Reliable, 0)
        .expect("bob's channel");
    let bob = ck.bob().space(&space()).expect("bob holds the space");
    let message = Bytes::from(vec![7u8; 64 << 10]);
    let emit = |bytes: Bytes| {
        bob.emit(&path(0), bytes, EmitOptions::reliable())
            .now_or_never()
            .expect("a Reliable emission with room does not wait")
            .expect("bob emits")
    };
    // The records the setup sent armed the sender's timer: let that checkpoint go, and half a
    // period more pass, so the case starts with the sender quiet and the last checkpoint more
    // than half a period back. Then one small message is sent and written, so that frames sent
    // since the last checkpoint wait for the period's timer (a `checkpoint_due` with nothing
    // sent queues nothing); it is far under the octet bound.
    ck.advance(25).await;
    ck.advance(15).await;
    ck.link.take_stream();
    ck.link.take_datagrams();
    emit(Bytes::from_static(b"first"));
    settle().await;
    assert!(
        ck.link.take_stream().iter().all(|f| !is_checkpoint(f)),
        "a small message is written with no checkpoint: its period has not passed"
    );
    // The paused clock, and nothing yields from here until the drain: the stream's task does not
    // run, so what is queued stays queued.
    step(25);
    // The period's timer fires: one checkpoint waits.
    tx.checkpoint_due(Instant::now());
    assert_eq!(tx.checkpoints_queued(), 1, "the timer queued a checkpoint");
    step(25);
    // A bound's worth of octets behind it (what the FIFO takes: 1 MiB): nothing is written yet,
    // so nothing asks.
    let batch = CHECKPOINT_OCTETS / message.len() - 1;
    for _ in 0..batch {
        emit(message.clone());
    }
    assert_eq!(tx.checkpoints_queued(), 1, "a second checkpoint was queued");
    // The stream's task runs, and the link takes what it is given each round: the checkpoint that
    // waited is written first, the messages behind it after; a second batch, once the first is
    // written, takes what was written past the bound, and a checkpoint is asked for by it. Never
    // two queued, never two written one after the other.
    let mut wire: Vec<bool> = Vec::new();
    for round in 0..20 {
        settle().await;
        assert!(
            tx.checkpoints_queued() <= 1,
            "two checkpoints queued at once"
        );
        wire.extend(ck.link.take_stream().iter().map(is_checkpoint));
        if round == 1 {
            for _ in 0..batch {
                emit(message.clone());
            }
        }
    }
    assert_eq!(
        tx.checkpoints_queued(),
        0,
        "everything queued was written, the checkpoints included"
    );
    assert!(
        wire.iter().filter(|c| **c).count() >= 2,
        "the timer's checkpoint, and the one the octets written asked for: {wire:?}"
    );
    assert!(
        wire.windows(2).all(|w| !(w[0] && w[1])),
        "two checkpoints were written one after the other: {wire:?}"
    );
}

/// What an honest sender leaves with no written checkpoint is within what a receiver accepts
/// unverified (`UNCOVERED_FRAMES`, `UNCOVERED_OCTETS`, channel.md §15.7), **whatever the clock**:
/// the sender cuts its stream by what it has written, not only by time. The clock is paused and
/// never moved, so no period passes and the half-period spacing of the time-triggered checkpoints
/// never opens; the sender writes at the rate the link takes, frames of 64 KiB, of 16 octets
/// (each its own frame) and of 400 KiB, and a message of 8 MiB in fragments. The receiver's
/// constants are used, not copies of them: between two written checkpoints the frames and octets
/// written never pass them.
#[tokio::test(flavor = "current_thread")]
async fn an_honest_sender_at_full_rate_never_leaves_more_than_the_receivers_bound_uncovered() {
    use super::verify::{UNCOVERED_FRAMES, UNCOVERED_OCTETS};
    let mut paused = false;
    for (size, count) in [
        (64usize << 10, 480usize),
        (16, 6_000),
        (400 << 10, 40),
        (8 << 20, 3),
    ] {
        let ck = ck(ChannelMode::Reliable, latest(), LinkConfig::default()).await;
        ck.pause_tick();
        if !std::mem::replace(&mut paused, true) {
            tokio::time::pause();
        }
        // The records the setup sent armed the sender's timer: let that checkpoint go, so the
        // case starts from a written checkpoint.
        ck.advance(25).await;
        ck.advance(15).await;
        ck.link.take_stream();
        ck.link.take_datagrams();
        let bob = ck.bob().space(&space()).expect("bob holds the space");
        // (checkpoints written, octets and frames since the last one, the worst of each)
        let mut seen = (0usize, 0usize, 0usize, 0usize, 0usize);
        let account = |seen: &mut (usize, usize, usize, usize, usize)| {
            for frame in ck.link.take_stream() {
                if is_checkpoint(&frame) {
                    *seen = (seen.0 + 1, 0, 0, seen.3, seen.4);
                } else {
                    seen.1 += frame.len();
                    seen.2 += 1;
                    seen.3 = seen.3.max(seen.1);
                    seen.4 = seen.4.max(seen.2);
                }
            }
        };
        for i in 0..count {
            let message = Bytes::from(vec![i as u8; size]);
            let at = path(0);
            let mut emission = Box::pin(bob.emit(&at, message, EmitOptions::reliable()));
            loop {
                match emission.as_mut().now_or_never() {
                    Some(done) => {
                        done.expect("bob emits");
                        break;
                    }
                    None => {
                        settle().await;
                        account(&mut seen);
                    }
                }
            }
            settle().await;
            account(&mut seen);
        }
        settle().await;
        account(&mut seen);
        let (checkpoints, _, _, octets, frames) = seen;
        assert!(
            checkpoints > 0,
            "{count} messages of {size} octets were written and no checkpoint"
        );
        assert!(
            octets <= UNCOVERED_OCTETS && frames <= UNCOVERED_FRAMES,
            "{count} messages of {size} octets at full rate left {frames} frames and {octets} \
             octets with no written checkpoint ({checkpoints} written); a receiver holds past \
             {UNCOVERED_FRAMES} frames or {UNCOVERED_OCTETS} octets"
        );
    }
}

/// The datagram lane does not go through the stream's FIFO, so a checkpoint queued behind a slow
/// stream does not hold it back by itself: a `Latest` sender whose stream the link does not take
/// would write datagrams past what a receiver accepts unverified. The lane therefore **waits**
/// for the checkpoint once `GATE_OCTETS` were written since the last one: the messages wait in
/// the `Latest` queue (a newer one of a name replaces an older, as for any wait), the lane
/// resumes when the checkpoint is written, and nothing is dropped or lost. The stream is made
/// slow by a link that takes one frame and then no more until the test drains it.
#[tokio::test(flavor = "current_thread")]
async fn a_datagram_lane_that_outruns_a_stalled_stream_waits_for_the_checkpoint_and_loses_nothing()
{
    use super::verify::UNCOVERED_OCTETS;
    let ck = ck(
        ChannelMode::Latest,
        latest(),
        LinkConfig {
            stream_window: 1,
            ..LinkConfig::default()
        },
    )
    .await;
    ck.pause_tick();
    tokio::time::pause();
    let tx = ck
        .bob()
        .inner
        .chan
        .tx
        .get(&space(), ChannelMode::Latest, 0)
        .expect("bob's channel");
    // The setup's checkpoint goes (the stream is empty: it takes the frame whole), and the link's
    // stream is left holding a frame nobody takes, so no other frame of it is written.
    ck.advance(25).await;
    ck.advance(15).await;
    ck.link.take_datagrams();
    let stats = &ck.bob().inner.chan.tx.stats;
    let mut last = stats.checkpoints.get();
    let (mut since, mut worst) = (0usize, 0usize);
    let payload = [7u8; 1_200];
    for i in 0..4_000u32 {
        ck.emit((i % 26) as u8, &payload).await;
        let now = stats.checkpoints.get();
        if now != last {
            last = now;
            since = 0;
        }
        since += ck
            .link
            .take_datagrams()
            .iter()
            .map(|f| f.len())
            .sum::<usize>();
        worst = worst.max(since);
    }
    assert!(
        worst <= UNCOVERED_OCTETS,
        "{worst} octets of datagrams were written with no checkpoint written after them (a \
         receiver holds past {UNCOVERED_OCTETS}), the stream stalled"
    );
    assert!(
        tx.pending() > 0,
        "the lane did not wait: nothing is pending after 4,000 messages over a stalled stream"
    );
    // The link takes the stream again: the checkpoint is written, the lane resumes, what waited
    // is sent. Nothing was dropped.
    for _ in 0..50 {
        ck.link.take_stream();
        settle().await;
        ck.link.take_datagrams();
        if tx.pending() == 0 {
            break;
        }
    }
    assert_eq!(tx.pending(), 0, "what waited for the checkpoint was sent");
    assert_eq!(stats.dropped.get(), 0, "nothing was dropped");
    assert_eq!(stats.lost_closed.get(), 0, "nothing was lost");
}

/// A channel that sends nothing says it is alive every 5 s, with an empty checkpoint, and no more.
#[tokio::test(flavor = "current_thread")]
async fn an_idle_channel_sends_one_empty_checkpoint_every_five_seconds() {
    let ck = ck(ChannelMode::Latest, latest(), LinkConfig::default()).await;
    ck.pause_tick();
    tokio::time::pause();
    let tx = &ck.bob().inner.chan.tx.stats;
    let (signed, empty) = (tx.checkpoints.get(), tx.empty_checkpoints.get());
    let mut at = Vec::new();
    let mut listing = Vec::new();
    let mut others = 0;
    for step in 0..(18_000 / 50u64) {
        ck.advance(50).await;
        for frame in ck.link.take_stream() {
            if is_checkpoint(&frame) {
                listing.push(!ck.record_of(&frame).entries.is_empty());
                at.push(step * 50);
            } else {
                others += 1;
            }
        }
        others += ck.link.take_datagrams().len();
    }
    assert_eq!(others, 0, "nothing but checkpoints is sent when idle");
    assert!(at.len() >= 3, "{at:?}");
    for pair in at.windows(2) {
        let gap = pair[1] - pair[0];
        assert!(
            (5_000..=5_000 + 250 + 50).contains(&gap),
            "empty checkpoints are 5 s apart (to the maintenance pass's 250 ms): {at:?}"
        );
    }
    // The first may list the frames the setup sent (the records that began the channel); every
    // one after it is empty.
    assert!(listing[1..].iter().all(|listed| !listed), "{listing:?}");
    let non_empty = u64::from(listing[0]);
    assert_eq!(tx.checkpoints.get() - signed, at.len() as u64);
    assert_eq!(
        tx.empty_checkpoints.get() - empty,
        at.len() as u64 - non_empty
    );
}

/// A receiver whose only reader is `Verified` delivers nothing as a frame is taken: the frame is
/// reported `Deferred`, and reaches the reader when a checkpoint lists it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_frame_taken_for_a_verified_only_reader_is_deferred_until_a_checkpoint_lists_it() {
    let mut ck = ck(ChannelMode::Latest, verified(), LinkConfig::default()).await;
    ck.pause_tick();
    let s = ck.start();
    let g0 = ck.data(s, 0, b"one");
    assert_eq!(ck.deliver(&g0, HONEST, ck.at(1)).await, Delivery::Deferred);
    assert!(ck.got().is_empty());
    let cp = ck.checkpoint(s + 1, s, s + 1, &[&g0]);
    ck.checkpoint_in(&cp, HONEST, 22).await;
    assert_eq!(ck.got(), vec![(path(0), b"one".to_vec())]);
}

/// A holder of the key seals the sender's genuine checkpoint again at fresh sequences, as fast as
/// it likes (security review M1): each would cost a hash and an Ed25519 verification on the one
/// task that reads every channel. A channel verifies a burst and then so many a second, and the
/// rest are dropped and counted, never taken for a forgery: nothing is barred, no evidence is
/// made, the session stands, and the sender's own next checkpoint is read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_genuine_checkpoint_sealed_again_at_fresh_sequences_is_bounded_before_it_is_verified() {
    let mut ck = ck(ChannelMode::Latest, latest(), LinkConfig::default()).await;
    ck.pause_tick();
    let s = ck.start();
    let g0 = ck.data(s, 0, b"one");
    ck.data_in(&g0, HONEST, 1).await;
    let before = ck.stats().checkpoints_verified.get();
    for i in 0..400u64 {
        let again = ck.checkpoint(s + 1 + i, s, s + 1, &[&g0]);
        assert_eq!(
            ck.deliver(&again, HOLDER, ck.at(2)).await,
            Delivery::Checkpoint,
            "re-sealed checkpoint {i}"
        );
    }
    let verified = ck.stats().checkpoints_verified.get() - before;
    assert_eq!(
        verified,
        super::verify::CHECKPOINT_BURST as u64,
        "a burst was verified, no more"
    );
    assert_eq!(ck.stats().checkpoints_over_rate.get(), 400 - verified);
    assert_eq!(
        ck.stats().checkpoints.get(),
        400,
        "every one was a checkpoint frame taken"
    );
    assert_eq!(ck.stats().bad_checkpoints.get(), 0, "dropped is not forged");
    assert!(ck.evidence().is_empty() && ck.bars().is_empty() && ck.alerts().is_empty());
    assert!(ck.session_held(), "the session stands");

    // A second later the channel verifies again: the sender's next checkpoint is read.
    let next = ck.checkpoint(s + 1_000, s, s + 1, &[&g0]);
    let verified = ck.stats().checkpoints_verified.get();
    ck.checkpoint_in(&next, HONEST, 1_100).await;
    assert_eq!(ck.stats().checkpoints_verified.get(), verified + 1);
    assert_eq!(
        ck.stats().checkpoints_over_rate.get(),
        400 - super::verify::CHECKPOINT_BURST as u64,
        "the sender's own was not over the rate"
    );
}

/// Channels that came earlier hold more than an equal part of the node's 16 MiB (the part shrinks
/// when a channel is added): a channel within its own part that finds the node's bytes taken
/// says so, with `budget_starved` (security review M7), and keeps what it can once they give
/// the excess back. What it could not keep is `unchecked`; nothing is delivered or judged wrongly.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_channel_within_its_part_that_finds_the_node_taken_counts_budget_starved() {
    let ck = ck(ChannelMode::Latest, latest(), LinkConfig::default()).await;
    ck.pause_tick();
    let s = ck.start();
    let budget = Arc::clone(&ck.carol().inner.chan.rx.budget);
    // Three channels with 4 MiB each and a fourth with what the node's fifth part allows, taken
    // while there were fewer channels to divide among.
    use super::verify::NODE_BYTES;
    let mut earlier = Vec::new();
    for mine in [4 << 20, 4 << 20, 4 << 20, NODE_BYTES / 5] {
        let share = budget.share();
        assert_eq!(share.try_charge(mine), super::verify::Charge::Granted);
        earlier.push((share, mine));
    }
    assert_eq!(ck.stats().budget_starved.get(), 0);
    let free = NODE_BYTES - budget.used();
    let mut frames = 0u64;
    let mut seq0 = s;
    while ck.stats().budget_starved.get() == 0 {
        let frame = ck.data(seq0, 0, &[7u8; 1_000]);
        // All inside the silence rule's 100 ms: nothing is held back for want of a checkpoint.
        ck.data_in(&frame, HONEST, 1).await;
        seq0 += 1;
        frames += 1;
        assert!(frames < 2_000, "{free} octets free, {frames} frames kept");
    }
    assert!(
        ck.stats().unchecked.get() >= 1,
        "the frame the node had no room for is unchecked"
    );
    assert!(budget.used() <= NODE_BYTES, "the node's bound holds");
    // The channels over their part give the excess back, and the channel keeps frames again.
    for (share, mine) in &earlier {
        share.release(*mine - 100_000);
    }
    let starved = ck.stats().budget_starved.get();
    let frame = ck.data(seq0, 0, &[7u8; 1_000]);
    ck.data_in(&frame, HONEST, 2).await;
    assert_eq!(ck.stats().budget_starved.get(), starved, "kept again");
}

/// The text of an alert says what is known of the bar (security review L3): with no bar attached
/// the face is NOT barred, and it says what to do; with one, the node asked.
#[test]
fn the_forgery_text_states_the_bar_outcome_it_knows() {
    let without = super::rx::bar_said(false, 9);
    assert!(
        without.contains("NOT barred") && without.contains("attach"),
        "{without}"
    );
    assert!(!without.contains("asked its forwarder"), "{without}");
    let with = super::rx::bar_said(true, 9);
    assert!(
        with.contains("asked its forwarder to bar face 9") && !with.contains("NOT barred"),
        "{with}"
    );
}

/// The checkpoint hash is taken when the ring is drained, not when a frame is sent: what a
/// checkpoint signs is the record an eager sender would have signed. A real sender sends frames
/// of both hash classes (SHA-256 to 2,048 octets, BLAKE3 above), and the record in its checkpoint
/// is the octets that `checkpoint::sign` makes of the same frames hashed one by one with the
/// digest crates directly, under the same range, epoch and key (Ed25519 signs deterministically,
/// so the whole record, signature included, is equal).
#[tokio::test(flavor = "current_thread")]
async fn a_checkpoint_hashed_when_the_ring_is_drained_is_the_record_an_eager_hash_signs() {
    use sha2::{Digest, Sha256};
    let ck = ck(ChannelMode::Reliable, latest(), LinkConfig::default()).await;
    ck.pause_tick();
    tokio::time::pause();
    // The records that began the channel are in the ring: let their checkpoint go first.
    ck.advance(25).await;
    ck.advance(15).await;
    ck.link.take_stream();
    ck.link.take_datagrams();
    let sizes = [64usize, 3_000, 20_000, 1, 2_000, 9_000];
    for (i, size) in sizes.iter().enumerate() {
        ck.emit(i as u8, &vec![i as u8 + 1; *size]).await;
    }
    ck.advance(25).await;
    ck.advance(15).await;
    // Every frame the sender sent but a checkpoint is listed: data and the records that bind names.
    let mut data = Vec::new();
    let mut checkpoints = Vec::new();
    for frame in ck
        .link
        .take_stream()
        .into_iter()
        .chain(ck.link.take_datagrams())
    {
        let header = Header::decode(&frame).unwrap();
        match header.kind {
            SideKind::Checkpoint => checkpoints.push(frame),
            _ => data.push((header.seq0, frame)),
        }
    }
    data.sort_by_key(|(seq0, _)| *seq0);
    assert!(data.iter().any(|(_, f)| f.len() > 2_048), "a BLAKE3 frame");
    assert!(
        data.iter().any(|(_, f)| f.len() <= 2_048),
        "a SHA-256 frame"
    );
    let record = {
        let opened = open(
            &ck.cipher,
            checkpoints.last().expect("a checkpoint").clone(),
            1 << 20,
        )
        .expect("a frame under the key");
        opened.plaintext().to_vec()
    };
    let decoded = Record::decode(&record).expect("a checkpoint");
    assert_eq!(
        decoded.entries.len(),
        data.len(),
        "the checkpoint lists every frame the sender sent since the last"
    );
    let eager: Vec<(u64, [u8; 16])> = data
        .iter()
        .map(|(seq0, frame)| {
            let mut hash = [0u8; 16];
            if frame.len() <= 2_048 {
                hash.copy_from_slice(&Sha256::digest(frame)[..16]);
            } else {
                hash.copy_from_slice(&blake3::hash(frame).as_bytes()[..16]);
            }
            (*seq0, hash)
        })
        .collect();
    let reference = checkpoint::sign(
        &*ck.bob().inner.signer,
        ck.info.channel,
        ck.send.key_epoch,
        decoded.lo,
        decoded.hi,
        &eager,
    )
    .unwrap();
    assert_eq!(
        record,
        reference.to_vec(),
        "the record signed when the ring was drained is the record signed over eager hashes"
    );
    assert!(
        decoded.verify(ck.info.channel, ck.send.key_epoch, &ck.public_key()),
        "and it verifies under the sender's key"
    );
}

/// The sender's device key is revoked at this node while its session lives (the node adopts a
/// version of the sender's trust context that revokes the key). The decoded checkpoint key the
/// session holds is the session's own, so what stops it is the standing judgement the frame layer
/// makes before it takes any frame: the trust generation moved, the sender is judged again, and a
/// key that no longer stands ends the session. The next frame (data or checkpoint, whichever
/// comes first), genuine as it is, sealed under the key held and signed by the key now revoked, is
/// not taken: nothing of it is delivered, no checkpoint is read or verified, the session is
/// dropped and the `Items` are told `NotMember`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sender_key_revoked_mid_session_stops_its_next_frame_and_its_next_checkpoint() {
    for first in ["a data frame", "a checkpoint"] {
        let mut ck = ck(ChannelMode::Latest, latest(), LinkConfig::default()).await;
        ck.pause_tick();
        let s = ck.start();
        let g0 = ck.data(s, 0, b"one");
        ck.data_in(&g0, HONEST, 1).await;
        let cp0 = ck.checkpoint(s + 1, s, s + 1, &[&g0]);
        ck.checkpoint_in(&cp0, HONEST, 2).await;
        assert_eq!(ck.got(), vec![(path(0), b"one".to_vec())]);
        let verified = ck.stats().checkpoints_verified.get();
        assert!(
            verified >= 1,
            "the checkpoint before the revocation verified"
        );
        // Built while bob's key stands: genuine, under the key held, signed by bob's key.
        let g1 = ck.data(s + 2, 1, b"two");
        let cp1 = ck.checkpoint(s + 3, s, s + 3, &[&g0, &g1]);

        let session = ck
            .carol()
            .inner
            .chan
            .sessions
            .get(ck.info.channel)
            .expect("carol holds the session");
        assert!(session.is_current());
        super::setup_tests::revoke_at(ck.carol(), &n("/bob"), ck.bob().writer());
        assert!(
            !session.is_current(),
            "the trust generation moved when the revocation was adopted"
        );

        let (refused, later) = if first == "a data frame" {
            (&g1, &cp1)
        } else {
            (&cp1, &g1)
        };
        let got = ck.deliver(refused, HONEST, ck.at(30)).await;
        assert!(
            matches!(&got, Delivery::Ended(EndReason::NotMember { .. })),
            "{first}, genuine, after the revocation: {got:?}"
        );
        assert_eq!(ck.stats().not_member.get(), 1, "{first}");
        assert_eq!(
            ck.stats().checkpoints_verified.get(),
            verified,
            "{first}: no checkpoint was verified after the revocation"
        );
        assert!(!ck.session_held(), "{first}: the session is dropped");
        // The other one, genuine as well, finds no session: a frame of a channel this node holds
        // no session for is dropped, or held (bounded, unread) for a session that is never
        // installed again, since the ask that would install it judges the revoked sender and is
        // refused. Neither delivers it, and neither verifies a checkpoint.
        let after = ck.deliver(later, HONEST, ck.at(31)).await;
        assert!(
            matches!(after, Delivery::Dropped(_) | Delivery::Held),
            "{first}: nothing more is taken: {after:?}"
        );
        assert_eq!(
            ck.stats().checkpoints_verified.get(),
            verified,
            "{first}: still no checkpoint verified"
        );
        let events = ck.events();
        assert!(
            matches!(
                events.last(),
                Some(Err(GetNotice::LiveEnded(LiveEnd::Ended {
                    reason: EndReason::NotMember { .. },
                    ..
                })))
            ),
            "{first}: the Items are told why: {events:?}"
        );
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, Ok((_, p)) if p == b"two")),
            "{first}: the frame after the revocation was delivered: {events:?}"
        );
    }
}

/// A `Reliable` channel read with `Trust::Verified`, whose sender wrote a little over 3 MiB (what
/// an honest sender leaves uncovered at most, about 3.25 MiB, channel.md §15.3) before the
/// checkpoint that covers it: nothing is lost (§13.12 item 82, closed). A `Verified` reader holds
/// each small frame twice, its sealed copy (the checkpoint's slot) and the opened frame it waits
/// to deliver (`covered` is true only for pooled frames). Both were charged to one 2 MiB share,
/// so about 1 MiB of honest uncovered data shed the oldest frames, told `Lagged` (219 of 1,200
/// frames of 1 KiB); the slots ([`super::verify::CHANNEL_BYTES`]) and the hold
/// ([`super::verify::HOLD_BYTES`]) are now 4 MiB each and counted apart, and the sender cuts a
/// checkpoint every 512 KiB.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_verified_reliable_reader_loses_nothing_of_what_an_honest_sender_leaves_uncovered() {
    let mut ck = ck(ChannelMode::Reliable, verified(), LinkConfig::default()).await;
    ck.pause_tick();
    let s = ck.start();
    let total: u64 = 3_000;
    let frames: Vec<Bytes> = (0..total)
        .map(|i| ck.data(s + i, (i % 20) as u8, &[(i % 251) as u8; 1_024]))
        .collect();
    for (i, frame) in frames.iter().enumerate() {
        let got = ck.deliver(frame, HONEST, ck.at(1 + i as u64 / 100)).await;
        assert_eq!(got, Delivery::Deferred, "frame {i}");
    }
    let refs: Vec<&Bytes> = frames.iter().collect();
    let cp = ck.checkpoint(s + total, s, s + total, &refs);
    ck.checkpoint_in(&cp, HONEST, 40).await;
    let events = ck.events();
    let lost: Vec<_> = events.iter().filter(|e| e.is_err()).collect();
    assert!(lost.is_empty(), "told lost: {lost:?}");
    assert_eq!(events.len() as u64, total, "every frame delivered");
}

/// **Invariant (channel.md §15.3, §15.4, §15.7; §13.12 item 82, closed): what an honest sender
/// leaves uncovered at a `Trust::Verified` reader never passes the reader's bound, under any
/// burst.** A real sender writes bursts of every shape (frames of 8 octets to a message of 8 MiB
/// in fragments, at the rate the link takes and with a link that takes one frame at a time, so
/// that its FIFO is full ahead of every checkpoint) to a `Verified` `Reliable` reader. The octets
/// of frames written since the last checkpoint that reached the reader never pass its slots'
/// bound ([`super::verify::CHANNEL_BYTES`]) nor its hold's ([`super::verify::HOLD_BYTES`]),
/// what it keeps in slots and holds never does either, and it loses nothing: no `Lagged`, no
/// frame `unchecked` or dropped from the hold, every message delivered, in order, verified.
/// The clock of the reader stands still, so no time rule helps it.
#[tokio::test(flavor = "current_thread")]
async fn an_honest_sender_never_leaves_more_uncovered_at_a_verified_reader_than_its_bound_under_any_burst()
 {
    use super::verify::{CHANNEL_BYTES, HOLD_BYTES, UNCOVERED_FRAMES};

    /// What the reader has seen of the burst.
    #[derive(Default)]
    struct Seen {
        wire: usize,
        frames: usize,
        max_wire: usize,
        max_frames: usize,
        max_slots: usize,
        max_hold: usize,
        checkpoints: usize,
        first: Option<u64>,
    }

    /// Hand the reader every frame the link holds, in order, and take what it delivers.
    async fn feed(ck: &mut Ck, seen: &mut Seen, events: &mut Vec<Event>) {
        for frame in ck.link.take_stream() {
            if seen.first.is_none() && !is_checkpoint(&frame) {
                seen.first = Some(Header::decode(&frame).expect("a frame").seq0);
            }
            if is_checkpoint(&frame) {
                seen.checkpoints += 1;
                seen.wire = 0;
                seen.frames = 0;
            } else {
                seen.wire += frame.len();
                seen.frames += 1;
                seen.max_wire = seen.max_wire.max(seen.wire);
                seen.max_frames = seen.max_frames.max(seen.frames);
            }
            let got = ck.deliver(&frame, HONEST, ck.at(1)).await;
            assert!(
                !matches!(got, Delivery::Ended(_)),
                "the reader's session ended: {got:?}"
            );
            let rx = ck
                .carol()
                .inner
                .chan
                .rx
                .channel(ck.info.channel)
                .expect("carol holds the channel");
            seen.max_slots = seen.max_slots.max(rx.slot_bytes());
            seen.max_hold = seen.max_hold.max(rx.deferred().1);
            events.extend(ck.events());
        }
    }

    let mut paused = false;
    for (size, count, one_frame_at_a_time, name_len) in [
        (1_024usize, 4_000usize, false, 0usize),
        (1_024, 4_000, true, 0),
        (16, 6_000, false, 0),
        (8, 140_000, true, 0),
        // 131,072 messages of 8 octets under a 240-octet name, every one inline (the clock is
        // paused: all are within the 200 ms of the bind): 34 MiB of frames in a full FIFO.
        (8, 140_000, true, 240),
        (64 << 10, 100, true, 0),
        (400 << 10, 30, true, 0),
        (8 << 20, 2, true, 0),
    ] {
        let link = LinkConfig {
            stream_window: if one_frame_at_a_time {
                1
            } else {
                LinkConfig::default().stream_window
            },
            ..LinkConfig::default()
        };
        let mut ck = ck(ChannelMode::Reliable, verified(), link).await;
        ck.pause_tick();
        if !std::mem::replace(&mut paused, true) {
            tokio::time::pause();
        }
        // The records the setup sent armed the sender's timer: let that checkpoint go.
        ck.advance(25).await;
        ck.advance(15).await;
        let (mut seen, mut events) = (Seen::default(), Vec::new());
        feed(&mut ck, &mut seen, &mut events).await;
        ck.link.take_datagrams();
        let bob = ck.bob().space(&space()).expect("bob holds the space");
        for i in 0..count {
            let message = Bytes::from(vec![i as u8; size]);
            let at = if name_len == 0 {
                path(0)
            } else {
                n(&format!("/{}", "x".repeat(name_len)))
            };
            let mut emission = Box::pin(bob.emit(&at, message, EmitOptions::reliable()));
            loop {
                match emission.as_mut().now_or_never() {
                    Some(done) => {
                        done.expect("bob emits");
                        break;
                    }
                    None => {
                        settle().await;
                        feed(&mut ck, &mut seen, &mut events).await;
                    }
                }
            }
        }
        // The periods run out: the checkpoint that covers the rest is written.
        for _ in 0..4_000 {
            if events.iter().filter(|e| e.is_ok()).count() >= count {
                break;
            }
            ck.advance(25).await;
            feed(&mut ck, &mut seen, &mut events).await;
        }
        let what = format!(
            "{count} messages of {size} octets, one frame at a time: {one_frame_at_a_time} \
             (events {}, held {}, checkpoints {}, uncovered now {} octets / {} frames, link {})",
            events.len(),
            ck.stats().held.get(),
            seen.checkpoints,
            seen.wire,
            seen.frames,
            ck.link.take_stream().len()
        );
        assert!(seen.checkpoints > 0, "{what}: no checkpoint was written");
        assert!(
            seen.max_wire <= CHANNEL_BYTES && seen.max_wire <= HOLD_BYTES,
            "{what}: {} octets were uncovered at the reader, past its bound ({CHANNEL_BYTES} \
             for slots, {HOLD_BYTES} for its hold)",
            seen.max_wire
        );
        assert!(
            seen.max_frames <= UNCOVERED_FRAMES,
            "{what}: {} frames were uncovered, past {UNCOVERED_FRAMES}",
            seen.max_frames
        );
        assert!(
            seen.max_slots <= CHANNEL_BYTES && seen.max_hold <= HOLD_BYTES,
            "{what}: the reader kept {} octets in slots and held {}",
            seen.max_slots,
            seen.max_hold
        );
        assert_eq!(
            ck.stats().unchecked.get(),
            0,
            "{what}: frames went unchecked"
        );
        assert_eq!(
            ck.stats().held_dropped.get(),
            0,
            "{what}: frames dropped from the hold"
        );
        assert!(ck.session_held(), "{what}: the session ended");
        // The harness dropped the frames of the ask itself (`ck`): the first data frame the
        // reader sees is `setup_gap` sequences past where its session begins, which it is told once.
        let setup_gap = seen.first.map_or(0, |first| first - ck.start());
        if matches!(events.first(), Some(Err(GetNotice::Lagged { missed })) if *missed == setup_gap)
        {
            let _ = events.remove(0);
        }
        let lost: Vec<_> = events
            .iter()
            .enumerate()
            .filter(|(_, e)| e.is_err())
            .take(3)
            .collect();
        assert!(
            lost.is_empty(),
            "{what}: told lost: {lost:?} (setup gap {setup_gap}, first {:?}, start {})",
            seen.first,
            ck.start()
        );
        assert_eq!(events.len(), count, "{what}: every message delivered");
        for (i, event) in events.iter().enumerate() {
            let (_, payload) = event.as_ref().expect("checked above");
            assert!(
                payload.len() == size && payload.iter().all(|b| *b == i as u8),
                "{what}: message {i} is not the one sent"
            );
        }
        eprintln!(
            "{what}: worst uncovered {} octets / {} frames, slots {}, hold {}, {} checkpoints",
            seen.max_wire, seen.max_frames, seen.max_slots, seen.max_hold, seen.checkpoints
        );
    }
}

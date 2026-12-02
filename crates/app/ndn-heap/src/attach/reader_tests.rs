//! The attached app's reading half (`SHAPES-ATTACH.md` §4.4.1, `SHAPES-RING.md` §6.6 and §8): the
//! app's `get` with live emissions reads, from the rings the holder names, the sessions of its
//! sibling apps and of remote senders, with the receiver a held node runs.
//!
//! Three rigs:
//!
//! * **driver**: a real `AttachedNode` whose holder is a script. The test says what the holder
//!   would (`READ_OPENED`, `READ_REKEY`, `READ_END`, `REFUSED`) and writes the frames of a fake
//!   sender into the in-memory ring itself, sealed under the key it gave, with checkpoints it
//!   signs: nothing the holder does can hide what the app does with a frame.
//! * **solo**: a real `Dispatcher` over a node with the in-memory ring host, real attached apps
//!   that emit (their own rings) and read (their siblings'), a driver app for what a hostile
//!   author does.
//! * **remote**: the real dispatcher over a node that asked a remote sender (a real node) for a
//!   session, and the relay ring the host made for it.
//!
//! Every wait is bounded.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use ndn_foundation_types::Name;
use ndn_security::{Ed25519Signer, Signer};
use ndn_transport::{SideClass, SideKind};

use super::auth::Right;
use super::error_map::{AttachReason, EndReason as HolderEnd};
use super::holder_kit::{App, eventually, peer_of};
use super::link::{AttachLink, CloseWhy};
use super::node::{AttachedConfig, AttachedNode};
use super::node_kit::{open_by_hand, state_body};
use super::reader::{RESYNC, SESSIONS_MAX};
use super::test_kit::pair_with;
use super::wire::{
    Evidence, ReadClose, ReadEnd, ReadOpen, ReadOpened, ReadRekey, Record, Refused, RingAddress,
    Secret,
};
use crate::chan::aead::{Aead, FrameCipher};
use crate::chan::carrier::{CarrierHost, RingOffered, RingRefused};
use crate::chan::checkpoint;
use crate::chan::evidence::EvidenceKind;
use crate::chan::frame::{Header, seal};
use crate::chan::items::Items;
use crate::chan::key::ChannelKey;
use crate::chan::limits::MESSAGE_DEFAULT;
use crate::chan::message::{MessageWriter, OutMessage};
use crate::chan::ring::frame_hash;
use crate::chan::ring_kit::Host;
use crate::chan::sessions::EndReason;
use crate::chan::verbs::{GetNotice, GetOptions, Got, Kind, LiveEnd, Modes, Select, Trust};
use crate::chan::wire::{ChannelMode, RingOwner};
use crate::error::{HeapError, NextStep};
use crate::node::tests::space;
use crate::space::Heap;
use crate::test_kit::n;

const WAIT: Duration = Duration::from_secs(10);

fn config() -> AttachedConfig {
    AttachedConfig::new("reader").welcomed(n("/bob"), n("/bob/phone"))
}

/// What a reader reads: no kept values, the modes and the trust given.
fn reading(trust: Trust, modes: Modes) -> GetOptions {
    GetOptions {
        kept: false,
        trust,
        modes,
        ..GetOptions::default()
    }
}

fn latest() -> Modes {
    Modes::only(ChannelMode::Latest)
}

fn reliable() -> Modes {
    Modes::only(ChannelMode::Reliable)
}

/// The next item, within `WAIT`: a notice is skipped.
async fn item(items: &mut Items) -> Got {
    tokio::time::timeout(WAIT, async {
        loop {
            match items.next().await.expect("the stream is open") {
                Ok(got) => return got,
                Err(_notice) => {}
            }
        }
    })
    .await
    .expect("an item within 10 s")
}

/// The next notice, within `WAIT`: an item is a failure.
async fn notice(items: &mut Items) -> GetNotice {
    match tokio::time::timeout(WAIT, items.next())
        .await
        .expect("a notice within 10 s")
        .expect("the stream is open")
    {
        Err(notice) => notice,
        Ok(got) => panic!("a notice was expected, an item came: {got:?}"),
    }
}

/// Nothing (item or notice) is ready within `within`.
async fn quiet(items: &mut Items, within: Duration) -> bool {
    tokio::time::timeout(within, items.next()).await.is_err()
}

/// The payload text of an item.
fn text(got: &Got) -> String {
    String::from_utf8_lossy(&got.bytes).into_owned()
}

fn slot_of(got: &Got) -> u16 {
    match &got.kind {
        Kind::Emitted(e) => e.slot,
        other => panic!("an emission was expected: {other:?}"),
    }
}

fn verified_of(got: &Got) -> bool {
    match &got.kind {
        Kind::Emitted(e) => e.verified,
        other => panic!("an emission was expected: {other:?}"),
    }
}

// -- The driver rig --------------------------------------------------------------------------------

/// An attached node whose holder is a script, with the space opened and a ring host.
struct Drive {
    node: AttachedNode,
    holder: App,
    heap: Heap,
    host: Arc<Host>,
}

async fn drive() -> Drive {
    let (holder_end, app_end) = pair_with(peer_of("reader"), peer_of("the-holder"));
    let node = AttachedNode::new(Arc::new(app_end), config());
    let host = Host::new();
    node.attach_ring_host(Arc::new(Arc::clone(&host)));
    let holder = App::new(holder_end);
    let heap = open_by_hand(&node, &holder, &space(), state_body(Right::Read)).await;
    Drive {
        node,
        holder,
        heap,
        host,
    }
}

impl Drive {
    fn get(&self, trust: Trust, modes: Modes) -> Items {
        self.heap
            .get(Select::Prefix(Name::root()), reading(trust, modes))
            .expect("a get of the attached space")
    }

    /// The `READ_OPEN` the app sent next.
    async fn read_open(&self) -> ReadOpen {
        match tokio::time::timeout(WAIT, self.holder.recv())
            .await
            .expect("the app sends a READ_OPEN")
        {
            Record::ReadOpen(open) => open,
            other => panic!("READ_OPEN expected: {other:?}"),
        }
    }

    /// What the app sent in the next 100 ms.
    async fn sent(&self) -> Vec<Record> {
        self.holder
            .pending()
            .await
            .into_iter()
            .map(|o| o.record)
            .collect()
    }

    fn stats(&self) -> &super::reader::ReadStats {
        &self.node.shared().reader.stats
    }

    /// The holder tells the app of `sender`'s session under the read `req`, and the app
    /// attaches its ring.
    async fn tell(&self, req: u64, sender: &Sender) {
        let ring = self.host.ring(&sender.ring_name).expect("the ring");
        // Read before the record is sent: the app may attach before the next line runs.
        let before = ring.attaches();
        self.holder.send(sender.opened(req)).await;
        eventually("the app attached the ring", || ring.attaches() > before).await;
        // Both lane tasks are reading from their registration point.
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

/// A fake sender: its key, its device key, and the ring it writes.
struct Sender {
    id: u64,
    slot: u16,
    mode: ChannelMode,
    device: Name,
    person: Name,
    key: [u8; 32],
    epoch: u32,
    signer: Ed25519Signer,
    ring_name: Name,
    ring: RingOffered,
    /// The next sequence.
    seq: u64,
    ckpt_ms: u64,
}

const START: u64 = 5;

impl Sender {
    async fn new(host: &Arc<Host>, ring: &str, id: u64, slot: u16, mode: ChannelMode) -> Sender {
        let ring_name = n(ring);
        let ring = CarrierHost::offer_ring(host, &ring_name, 0, 1200)
            .await
            .expect("the host offers a ring");
        Sender {
            id,
            slot,
            mode,
            device: n("/bob/phone"),
            person: n("/bob"),
            key: [id as u8 ^ 0x5A; 32],
            epoch: 0,
            signer: Ed25519Signer::from_seed(&[0x42; 32], n("/bob/phone/KEY/1")),
            ring_name,
            ring,
            seq: START,
            ckpt_ms: 0,
        }
    }

    fn with_checkpoints(mut self, ms: u64) -> Sender {
        self.ckpt_ms = ms;
        self
    }

    fn public(&self) -> [u8; 32] {
        <[u8; 32]>::try_from(&self.signer.public_key().unwrap()[..]).unwrap()
    }

    fn cipher(&self) -> FrameCipher {
        self.cipher_under(self.key, self.epoch)
    }

    fn cipher_under(&self, key: [u8; 32], epoch: u32) -> FrameCipher {
        FrameCipher::new(
            &ChannelKey::from_bytes(key).frame_key(self.id, epoch),
            Aead::preferred(),
        )
    }

    fn opened(&self, req: u64) -> Record {
        Record::ReadOpened(ReadOpened {
            req,
            id: self.id,
            slot: self.slot,
            slots: vec![self.slot],
            sender: self.device.clone(),
            person: self.person.clone(),
            mode: self.mode,
            key: Secret(self.key),
            key_epoch: self.epoch,
            aead: Aead::preferred(),
            ckpt_ms: self.ckpt_ms,
            sender_key: self.public(),
            ring: RingAddress {
                name: self.ring_name.clone(),
                secret: Secret(self.ring.secret),
                owner: RingOwner::Origin,
                tag: [0; 8],
            },
            seq: self.seq,
            table: Vec::new(),
            window: None,
            frame_max: 1200,
            lifetime: 3600,
        })
    }

    fn class(&self) -> SideClass {
        if self.mode == ChannelMode::Latest {
            SideClass::Datagram
        } else {
            SideClass::Stream
        }
    }

    /// A sealed data frame of one message `payload` at `path`, at the next sequence.
    fn data(&mut self, path: &str, payload: &[u8]) -> (u64, Bytes) {
        let (seq, frame) = self.data_under(path, payload, self.key, self.epoch);
        (seq, frame)
    }

    /// [`Self::data`] sealed under `key` of `epoch`.
    fn data_under(
        &mut self,
        path: &str,
        payload: &[u8],
        key: [u8; 32],
        epoch: u32,
    ) -> (u64, Bytes) {
        let seq = self.seq;
        self.seq += 1;
        let mut name = vec![0x08, path.len() as u8];
        name.extend_from_slice(path.as_bytes());
        let mut writer = MessageWriter::new(
            self.class(),
            self.id,
            epoch as u8,
            seq,
            20_000,
            20_000,
            MESSAGE_DEFAULT,
        )
        .unwrap();
        let mut message = OutMessage::new(1, payload);
        message.name = Some(&name);
        writer.push(&message).unwrap();
        (seq, writer.seal(&self.cipher_under(key, epoch)).unwrap())
    }

    /// A sealed data frame of the genuine sender's at `seq` that is not the one it wrote there:
    /// what a holder of the key writes.
    fn forged_at(&self, seq: u64, path: &str, payload: &[u8]) -> Bytes {
        let mut name = vec![0x08, path.len() as u8];
        name.extend_from_slice(path.as_bytes());
        let mut writer = MessageWriter::new(
            self.class(),
            self.id,
            self.epoch as u8,
            seq,
            20_000,
            20_000,
            MESSAGE_DEFAULT,
        )
        .unwrap();
        let mut message = OutMessage::new(1, payload);
        message.name = Some(&name);
        writer.push(&message).unwrap();
        writer.seal(&self.cipher()).unwrap()
    }

    /// A sealed checkpoint listing `entries` over `[lo, hi)`, signed by `signer`, at the next
    /// sequence.
    fn checkpoint_signed_by(
        &mut self,
        signer: &Ed25519Signer,
        lo: u64,
        hi: u64,
        entries: &[(u64, [u8; 16])],
    ) -> Bytes {
        let plaintext = checkpoint::sign(signer, self.id, self.epoch, lo, hi, entries).unwrap();
        let seq = self.seq;
        self.seq += 1;
        let header = Header::new(
            SideClass::Stream,
            SideKind::Checkpoint,
            self.id,
            self.epoch as u8,
            seq,
            0,
        )
        .unwrap();
        seal(&self.cipher(), &header, &plaintext).unwrap()
    }

    /// The sender's own checkpoint of the frames `listed` (`(seq, frame)`).
    fn checkpoint(&mut self, listed: &[(u64, Bytes)]) -> Bytes {
        let entries: Vec<(u64, [u8; 16])> = listed
            .iter()
            .map(|(seq, frame)| (*seq, frame_hash(frame)))
            .collect();
        let lo = listed.iter().map(|(s, _)| *s).min().unwrap_or(self.seq);
        let hi = listed
            .iter()
            .map(|(s, _)| *s)
            .max()
            .map_or(self.seq, |s| s + 1);
        let signer = Ed25519Signer::from_seed(&[0x42; 32], n("/bob/phone/KEY/1"));
        self.checkpoint_signed_by(&signer, lo, hi, &entries)
    }

    /// Write `frame` to the lane it belongs to.
    async fn write(&self, frame: Bytes) {
        if self.class() == SideClass::Datagram {
            self.ring
                .carrier
                .try_send_datagram(frame)
                .expect("datagram");
        } else {
            self.ring.carrier.send_stream(frame).await.expect("stream");
        }
    }

    /// Write `frame` to the stream lane (a checkpoint always goes there).
    async fn write_stream(&self, frame: Bytes) {
        self.ring.carrier.send_stream(frame).await.expect("stream");
    }
}

// -- The listener ------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_listener_serves_every_get_of_a_space_and_modes_and_the_last_drop_closes_it() {
    let d = drive().await;
    let a = d.get(Trust::Prompt, Modes::ALL);
    let open = d.read_open().await;
    assert_eq!(
        (
            open.space.clone(),
            open.sender.clone(),
            open.modes,
            open.slot
        ),
        (space(), None, Modes::ALL, None),
        "a listener names no sender"
    );
    // The same space and modes: the listener is shared. Other modes: a listener of their own.
    let b = d.get(Trust::Verified, Modes::ALL);
    let c = d.get(Trust::Prompt, latest());
    let other = d.read_open().await;
    assert_eq!(other.modes, latest());
    assert!(
        d.sent().await.is_empty(),
        "no second READ_OPEN for the same space and modes"
    );
    assert_eq!(d.stats().opens.load(Ordering::SeqCst), 2);

    drop(a);
    assert!(
        d.sent().await.is_empty(),
        "the listener outlives the first `get`"
    );
    drop(b);
    let closed = d.sent().await;
    assert!(
        matches!(&closed[..], [Record::ReadClose(ReadClose { req })] if *req == open.req),
        "the last `get` closes the listener: {closed:?}"
    );
    drop(c);
    let closed = d.sent().await;
    assert!(
        matches!(&closed[..], [Record::ReadClose(ReadClose { req })] if *req == other.req),
        "{closed:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_get_with_no_live_part_or_no_mode_listens_to_nobody() {
    let d = drive().await;
    let _off = d
        .heap
        .get(
            Select::Prefix(Name::root()),
            GetOptions {
                live: crate::chan::verbs::Live::Off,
                ..GetOptions::default()
            },
        )
        .unwrap();
    let _none = d.get(
        Trust::Prompt,
        Modes {
            latest: false,
            reliable: false,
            window: false,
        },
    );
    let sent = d.sent().await;
    assert!(
        sent.iter().all(|r| !matches!(r, Record::ReadOpen(_))),
        "{sent:?}"
    );
}

// -- Reading a session ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_opened_session_is_read_in_both_classes_through_the_receiver_a_held_node_runs() {
    let d = drive().await;
    let mut items = d.get(Trust::Prompt, Modes::ALL);
    let open = d.read_open().await;
    let mut datagrams = Sender::new(&d.host, "/ring/d", 11, 1, ChannelMode::Latest).await;
    let mut streams = Sender::new(&d.host, "/ring/s", 12, 2, ChannelMode::Reliable).await;
    d.tell(open.req, &datagrams).await;
    d.tell(open.req, &streams).await;

    let (_, frame) = datagrams.data("a", b"newest");
    datagrams.write(frame).await;
    let got = item(&mut items).await;
    assert_eq!((got.path.clone(), text(&got)), (n("/a"), "newest".into()));
    assert_eq!(slot_of(&got), 1, "the slot the holder named");
    assert!(
        !verified_of(&got),
        "Prompt: authenticated as a holder of K's only"
    );
    assert_eq!(
        (got.author.by.clone(), got.author.writer.clone()),
        (n("/bob"), n("/bob/phone")),
        "the person the holder judged, the device that sent"
    );

    for i in 0..3u8 {
        let (_, frame) = streams.data("s", &[b'0' + i]);
        streams.write(frame).await;
    }
    let mut texts = Vec::new();
    for _ in 0..3 {
        let got = item(&mut items).await;
        assert_eq!(slot_of(&got), 2);
        texts.push(text(&got));
    }
    assert_eq!(texts, ["0", "1", "2"], "a reliable channel in its order");
    assert_eq!(d.stats().attached.load(Ordering::SeqCst), 2);
    assert_eq!(
        d.host.all().iter().map(|r| r.attaches()).sum::<u64>(),
        2,
        "one reader on each ring: no connection to any forwarder was made"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_waits_for_the_checkpoint_that_lists_the_frame_and_prompt_does_not() {
    let d = drive().await;
    let mut prompt = d.get(Trust::Prompt, reliable());
    let mut verified = d.get(Trust::Verified, reliable());
    let open = d.read_open().await;
    let mut s = Sender::new(&d.host, "/ring/v", 21, 1, ChannelMode::Reliable)
        .await
        .with_checkpoints(50);
    d.tell(open.req, &s).await;

    let (seq, frame) = s.data("x", b"one");
    s.write(frame.clone()).await;
    let got = item(&mut prompt).await;
    assert_eq!(text(&got), "one");
    assert!(!verified_of(&got));
    assert!(
        quiet(&mut verified, Duration::from_millis(300)).await,
        "Verified takes nothing before a checkpoint lists it"
    );
    let ck = s.checkpoint(&[(seq, frame)]);
    s.write_stream(ck).await;
    let got = item(&mut verified).await;
    assert_eq!(text(&got), "one");
    assert!(verified_of(&got), "the checkpoint listed it");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_frame_a_checkpoint_does_not_list_is_never_delivered_as_the_senders_and_is_evidence() {
    let d = drive().await;
    let mut prompt = d.get(Trust::Prompt, reliable());
    let mut verified = d.get(Trust::Verified, reliable());
    let open = d.read_open().await;
    let mut s = Sender::new(&d.host, "/ring/f", 31, 1, ChannelMode::Reliable)
        .await
        .with_checkpoints(50);
    d.tell(open.req, &s).await;

    // What a holder of K writes at the sequence the sender will use for its own message.
    let forged = s.forged_at(START, "x", b"FORGED");
    s.write(forged).await;
    let got = item(&mut prompt).await;
    assert_eq!(
        text(&got),
        "FORGED",
        "Prompt gives it at once, as the key holder's"
    );
    assert!(!verified_of(&got));

    // The sender then writes its own message at that sequence: a second authentic frame at one
    // sequence is a conflict, and the checkpoint that lists the genuine one shows which is whose.
    let genuine = s.forged_at(START, "x", b"genuine");
    s.write(genuine.clone()).await;
    let ck = s.checkpoint(&[(START, genuine)]);
    s.write_stream(ck).await;

    // The evidence goes to the holder, and nothing forged is ever given to Verified.
    let sent = loop {
        let records = d.sent().await;
        if let Some(found) = records.iter().find_map(|r| match r {
            Record::Evidence(e) => Some(e.clone()),
            _ => None,
        }) {
            break found;
        }
    };
    assert_eq!(sent.id, s.id);
    assert_eq!(sent.evidence.channel, s.id);
    assert_eq!(sent.evidence.sender, n("/bob/phone"));
    assert!(
        matches!(
            sent.evidence.kind,
            EvidenceKind::Conflict | EvidenceKind::Mismatch
        ),
        "{:?}",
        sent.evidence.kind
    );
    // The Prompt reader is told which of its items to take back.
    let mut retracted = false;
    for _ in 0..4 {
        if let Ok(Some(Err(GetNotice::Retracted { slot, from, to, .. }))) =
            tokio::time::timeout(Duration::from_millis(500), prompt.next()).await
        {
            assert_eq!((slot, from, to), (1, START, START));
            retracted = true;
            break;
        }
    }
    let _ = retracted;
    while let Ok(Some(next)) =
        tokio::time::timeout(Duration::from_millis(300), verified.next()).await
    {
        if let Ok(got) = next {
            assert_ne!(
                text(&got),
                "FORGED",
                "a forgery is never delivered as verified"
            );
        }
    }
    assert!(d.stats().evidence_sent.load(Ordering::SeqCst) >= 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn evidence_is_sent_to_the_holder_at_the_holders_rate_and_the_rest_is_counted_and_dropped() {
    let d = drive().await;
    let items = d.get(Trust::Prompt, reliable());
    let open = d.read_open().await;
    let mut s = Sender::new(&d.host, "/ring/ev", 32, 1, ChannelMode::Reliable)
        .await
        .with_checkpoints(50);
    d.tell(open.req, &s).await;
    // A key holder's frame at each of 40 sequences, then a checkpoint of the sender's that lists
    // the sender's own frames there: a mismatch for each.
    const PAIRS: u64 = 40;
    let mut genuine = Vec::new();
    for i in 0..PAIRS {
        let forged = s.forged_at(START + i, "x", b"FORGED");
        s.write(forged).await;
        let frame = s.forged_at(START + i, "x", b"genuine");
        s.write(frame.clone()).await;
        genuine.push((START + i, frame));
    }
    let ck = s.checkpoint(&genuine);
    s.write_stream(ck).await;
    eventually("the evidence was judged", || {
        let st = d.stats();
        st.evidence_sent.load(Ordering::SeqCst) + st.evidence_limited.load(Ordering::SeqCst)
            >= PAIRS
    })
    .await;
    let (sent, limited) = (
        d.stats().evidence_sent.load(Ordering::SeqCst),
        d.stats().evidence_limited.load(Ordering::SeqCst),
    );
    // The holder's bound: a burst of 8, then one a second. The rest is counted and dropped.
    assert!((8..=10).contains(&sent), "sent {sent}, limited {limited}");
    assert!(limited >= PAIRS - 10, "sent {sent}, limited {limited}");
    drop(items);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_checkpoint_the_senders_key_did_not_sign_is_evidence_and_ends_the_session() {
    let d = drive().await;
    let mut items = d.get(Trust::Prompt, reliable());
    let open = d.read_open().await;
    let mut s = Sender::new(&d.host, "/ring/b", 41, 1, ChannelMode::Reliable)
        .await
        .with_checkpoints(50);
    d.tell(open.req, &s).await;
    let (seq, frame) = s.data("x", b"one");
    s.write(frame.clone()).await;
    assert_eq!(text(&item(&mut items).await), "one");

    // A checkpoint sealed under K (any key holder can) and signed by another key.
    let eve = Ed25519Signer::from_seed(&[7; 32], n("/eve/phone/KEY/1"));
    let ck = s.checkpoint_signed_by(&eve, seq, seq + 1, &[(seq, frame_hash(&frame))]);
    s.write_stream(ck).await;

    let evidence = loop {
        let records = d.sent().await;
        if let Some(e) = records.into_iter().find_map(|r| match r {
            Record::Evidence(e) => Some(e),
            _ => None,
        }) {
            break e;
        }
    };
    assert_eq!(evidence.evidence.kind, EvidenceKind::BadCheckpoint);
    assert_eq!(evidence.id, s.id);
    match notice(&mut items).await {
        GetNotice::LiveEnded(LiveEnd::Ended { writer, reason }) => {
            assert_eq!(writer, n("/bob/phone"));
            assert!(
                matches!(reason, EndReason::BadCheckpoint { .. }),
                "{reason:?}"
            );
        }
        other => panic!("{other:?}"),
    }
    eventually("the session is forgotten", || {
        d.node.shared().reader.sessions() == 0
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn evidence_for_a_channel_the_app_does_not_read_is_dropped_and_counted() {
    use crate::chan::evidence::ChannelEvidence;
    use crate::chan::rx::RxHost;
    use crate::error::Timestamp;
    let d = drive().await;
    let shared = d.node.shared();
    let evidence = ChannelEvidence::new(
        EvidenceKind::Mismatch,
        99,
        n("/bob/phone"),
        0,
        5,
        Bytes::from_static(b"frame"),
        ndn_transport::FaceId(1),
        Bytes::new(),
        Timestamp(1),
    );
    super::reader::ReadHost(shared).evidence(evidence);
    assert_eq!(
        shared.reader.stats.evidence_dropped.load(Ordering::SeqCst),
        1
    );
    assert!(
        d.sent()
            .await
            .iter()
            .all(|r| !matches!(r, Record::Evidence(_)))
    );
    let _ = Evidence {
        id: 0,
        evidence: ChannelEvidence::new(
            EvidenceKind::Mismatch,
            0,
            n("/x"),
            0,
            0,
            Bytes::new(),
            ndn_transport::FaceId(0),
            Bytes::new(),
            Timestamp(0),
        ),
    };
}

// -- What the holder says ----------------------------------------------------------------------

/// What the sinks of `items` are told when the holder ends session `id` with `reason`.
async fn session_end_notice(reason: HolderEnd, text: Option<&str>) -> GetNotice {
    let d = drive().await;
    let mut items = d.get(Trust::Prompt, reliable());
    let open = d.read_open().await;
    let s = Sender::new(&d.host, "/ring/e", 51, 1, ChannelMode::Reliable).await;
    d.tell(open.req, &s).await;
    d.holder
        .send(Record::ReadEnd(ReadEnd {
            req: open.req,
            id: Some(s.id),
            slot: Some(1),
            reason,
            text: text.map(str::to_owned),
        }))
        .await;
    notice(&mut items).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn read_end_reasons_map_to_the_notices_with_the_holders_words_and_what_to_do() {
    // The sender is gone: the sender's own end.
    match session_end_notice(HolderEnd::SenderGone, None).await {
        GetNotice::LiveEnded(LiveEnd::Ended { reason, writer }) => {
            assert_eq!((reason, writer), (EndReason::Closed, n("/bob/phone")));
        }
        other => panic!("{other:?}"),
    }
    // The holder is closing.
    match session_end_notice(HolderEnd::Closing, None).await {
        GetNotice::LiveEnded(LiveEnd::Ended { reason, .. }) => assert_eq!(reason, EndReason::Left),
        other => panic!("{other:?}"),
    }
    // A loss of standing says the holder's words and what to do.
    for (reason, step) in [
        (HolderEnd::StandingLost, None),
        (
            HolderEnd::TrustMoved,
            Some("ask the person who owns the space"),
        ),
        (HolderEnd::KeyRotationEnded, Some("retry later")),
    ] {
        match session_end_notice(reason, Some("the holder's own words")).await {
            GetNotice::LiveEnded(LiveEnd::Ended {
                reason: EndReason::NotMember { why },
                ..
            }) => {
                assert!(why.starts_with("the holder's own words"), "{why}");
                match step {
                    Some(step) => assert!(why.contains(step), "{reason:?}: {why}"),
                    None => assert!(!why.contains("next:"), "{why}"),
                }
            }
            other => panic!("{reason:?}: {other:?}"),
        }
    }
}

/// What `items` is told when the holder ends the whole read with `reason`.
async fn read_end_notice(reason: HolderEnd) -> (GetNotice, Drive) {
    let d = drive().await;
    let mut items = d.get(Trust::Prompt, reliable());
    let open = d.read_open().await;
    let s = Sender::new(&d.host, "/ring/w", 61, 1, ChannelMode::Reliable).await;
    d.tell(open.req, &s).await;
    d.holder
        .send(Record::ReadEnd(ReadEnd {
            req: open.req,
            id: None,
            slot: None,
            reason,
            text: Some("the person withdrew the right".into()),
        }))
        .await;
    let told = notice(&mut items).await;
    drop(items);
    (told, d)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_end_of_a_whole_read_ends_the_live_part_with_the_reasons_words_and_what_to_do() {
    let (told, d) = read_end_notice(HolderEnd::GrantWithdrawn).await;
    match told {
        GetNotice::LiveEnded(LiveEnd::NoPath { why }) => {
            assert!(why.starts_with("the person withdrew the right"), "{why}");
            assert!(why.contains("ask the person who owns the space"), "{why}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(d.stats().reads_ended.load(Ordering::SeqCst), 1);
    assert_eq!(
        d.node.shared().reader.sessions(),
        0,
        "the sessions the read alone told go with it, and say nothing more"
    );
    let (told, _d) = read_end_notice(HolderEnd::Closing).await;
    match told {
        GetNotice::LiveEnded(LiveEnd::NoPath { why }) => {
            assert!(why.contains("retry later"), "{why}")
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_read_open_ends_the_live_part_of_the_get_with_the_refusals_words() {
    let d = drive().await;
    let mut items = d.get(Trust::Prompt, latest());
    let open = d.read_open().await;
    d.holder
        .send(Record::Refused(Refused::from_heap(
            open.req,
            &HeapError::NotAllowed {
                space: space(),
                refused: crate::Access::Read,
                why: "the person has not allowed this app to read the space".into(),
            },
        )))
        .await;
    match notice(&mut items).await {
        GetNotice::LiveEnded(LiveEnd::NoPath { why }) => {
            assert!(why.contains("has not allowed this app to read"), "{why}");
            assert!(why.contains("ask the person who owns the space"), "{why}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(d.stats().reads_refused.load(Ordering::SeqCst), 1);
    // The refusal is final for that listener: a new `get` asks again.
    let _again = d.get(Trust::Prompt, latest());
    let reopened = d.read_open().await;
    assert_ne!(reopened.req, open.req);
    let _ = AttachReason::TooMany;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_told_by_two_listeners_is_one_ring_and_ends_with_the_last_that_ends_it() {
    let d = drive().await;
    let mut both = d.get(Trust::Prompt, Modes::ALL);
    let first = d.read_open().await;
    let mut one = d.get(Trust::Prompt, latest());
    let second = d.read_open().await;
    let mut s = Sender::new(&d.host, "/ring/t", 71, 1, ChannelMode::Latest).await;
    d.tell(first.req, &s).await;
    d.holder.send(s.opened(second.req)).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(d.stats().shared.load(Ordering::SeqCst), 1);
    // The holder renews and pushes it again: a read is in the list once.
    for _ in 0..20 {
        d.holder.send(s.opened(second.req)).await;
    }
    eventually("the repeats were taken", || {
        d.stats().shared.load(Ordering::SeqCst) >= 21
    })
    .await;
    assert_eq!(
        d.node.shared().reader.told_by(71),
        2,
        "two reads, once each"
    );
    assert_eq!(
        d.host.attach_calls.load(Ordering::SeqCst),
        1,
        "one ring, one attach"
    );

    let (_, frame) = s.data("a", b"v");
    s.write(frame).await;
    assert_eq!(text(&item(&mut both).await), "v");
    assert_eq!(text(&item(&mut one).await), "v");

    let end = |req| {
        Record::ReadEnd(ReadEnd {
            req,
            id: Some(71),
            slot: Some(1),
            reason: HolderEnd::SenderGone,
            text: None,
        })
    };
    d.holder.send(end(first.req)).await;
    assert!(
        quiet(&mut both, Duration::from_millis(300)).await,
        "the other read still tells it"
    );
    d.holder.send(end(second.req)).await;
    assert!(matches!(
        notice(&mut both).await,
        GetNotice::LiveEnded(LiveEnd::Ended { .. })
    ));
    assert_eq!(d.stats().ended.load(Ordering::SeqCst), 1);
}

// -- What the host says --------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_that_refuses_the_ring_ends_the_session_with_its_words_and_never_panics() {
    let d = drive().await;
    let mut items = d.get(Trust::Prompt, latest());
    let open = d.read_open().await;
    let s = Sender::new(&d.host, "/ring/r", 81, 1, ChannelMode::Latest).await;
    for (refused, words, step) in [
        (
            RingRefused::Unavailable("no ring directory".into()),
            "no ring directory",
            "fix this host's ring support",
        ),
        (
            RingRefused::Declined("the owner is another user".into()),
            "the owner is another user",
            "ask the owner of the ring",
        ),
        (
            RingRefused::NotHere,
            "no such ring",
            "the sender is on another host",
        ),
    ] {
        *d.host.refuse_attach.lock() = Some(refused);
        d.holder.send(s.opened(open.req)).await;
        match notice(&mut items).await {
            GetNotice::LiveEnded(LiveEnd::NoPath { why }) => {
                assert!(why.contains(words), "{why}");
                assert!(why.contains(step), "{why}");
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(d.stats().attach_failed.load(Ordering::SeqCst), 3);
    assert_eq!(d.node.shared().reader.sessions(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_without_a_ring_host_says_what_to_give_it() {
    let (holder_end, app_end) = pair_with(peer_of("reader"), peer_of("the-holder"));
    let node = AttachedNode::new(Arc::new(app_end), config());
    let holder = App::new(holder_end);
    let heap = open_by_hand(&node, &holder, &space(), state_body(Right::Read)).await;
    let mut items = heap
        .get(
            Select::Prefix(Name::root()),
            reading(Trust::Prompt, latest()),
        )
        .unwrap();
    let Record::ReadOpen(open) = holder.recv().await else {
        panic!("READ_OPEN");
    };
    let host = Host::new();
    let s = Sender::new(&host, "/ring/h", 91, 1, ChannelMode::Latest).await;
    holder.send(s.opened(open.req)).await;
    match notice(&mut items).await {
        GetNotice::LiveEnded(LiveEnd::NoPath { why }) => {
            assert!(why.contains("attach_ring_host"), "{why}");
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rings_read_at_once_are_bounded_and_the_one_over_is_told_with_its_words() {
    let d = drive().await;
    let mut items = d.get(Trust::Prompt, latest());
    let open = d.read_open().await;
    for i in 0..SESSIONS_MAX as u64 {
        // One device per session: a sender's slot is one session, and a new channel of the slot
        // replaces it.
        let mut s = Sender::new(
            &d.host,
            &format!("/ring/n{i}"),
            1000 + i,
            1,
            ChannelMode::Latest,
        )
        .await;
        s.device = n(&format!("/bob/d{i}"));
        d.holder.send(s.opened(open.req)).await;
    }
    eventually("every ring is attached", || {
        d.stats().attached.load(Ordering::SeqCst) == SESSIONS_MAX as u64
    })
    .await;
    let mut over = Sender::new(&d.host, "/ring/over", 5000, 1, ChannelMode::Latest).await;
    over.device = n("/bob/over");
    d.holder.send(over.opened(open.req)).await;
    match notice(&mut items).await {
        GetNotice::LiveEnded(LiveEnd::NoPath { why }) => {
            assert!(why.contains("already reads 64 rings"), "{why}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(d.stats().over_cap.load(Ordering::SeqCst), 1);
    assert_eq!(
        d.stats().attached.load(Ordering::SeqCst),
        SESSIONS_MAX as u64
    );
    let _ = NextStep::None;
}

// -- Keys ----------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_frame_under_a_key_the_reader_was_never_given_is_never_delivered_and_one_under_a_key_that_is_on_its_way_is()
 {
    let d = drive().await;
    let mut items = d.get(Trust::Prompt, latest());
    let open = d.read_open().await;
    let mut s = Sender::new(&d.host, "/ring/k", 101, 1, ChannelMode::Latest).await;
    d.tell(open.req, &s).await;
    let new_key = [0xC3; 32];

    // The author seals under epoch 1 as soon as it has it; the holder's READ_REKEY crosses the
    // frame: the lane waits for it and the frame is read, not lost.
    let (_, frame) = s.data_under("a", b"after the rekey", new_key, 1);
    s.write(frame).await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        quiet(&mut items, Duration::from_millis(100)).await,
        "no key yet"
    );
    d.holder
        .send(Record::ReadRekey(ReadRekey {
            id: s.id,
            key: Secret(new_key),
            key_epoch: 1,
        }))
        .await;
    let got = item(&mut items).await;
    assert_eq!(text(&got), "after the rekey");
    assert_eq!(d.stats().rekey_waits.load(Ordering::SeqCst), 1);
    assert_eq!(d.stats().rekeyed.load(Ordering::SeqCst), 1);

    // A reader that is never given epoch 2 (a removed member) reads nothing of it, and the lane
    // does not wait again for each frame.
    let (_, frame) = s.data_under("a", b"epoch two", [0xD4; 32], 2);
    s.write(frame).await;
    tokio::time::sleep(Duration::from_millis(1_300)).await;
    assert!(quiet(&mut items, Duration::from_millis(100)).await);
    let before = std::time::Instant::now();
    for i in 0..5u8 {
        let (_, frame) = s.data_under("a", &[i], [0xD4; 32], 2);
        s.write(frame).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        before.elapsed() < Duration::from_secs(1),
        "no wait per frame"
    );
    assert!(quiet(&mut items, Duration::from_millis(100)).await);
    assert_eq!(
        d.stats().rekey_waits.load(Ordering::SeqCst),
        2,
        "one wait for each epoch"
    );
    // A READ_REKEY of an older epoch or of the one held (late, replayed, or a holder's mistake)
    // changes nothing: it is not a new key, and the key held still reads.
    for (epoch, key) in [(0u32, s.key), (1, [0xEE; 32])] {
        d.holder
            .send(Record::ReadRekey(ReadRekey {
                id: s.id,
                key: Secret(key),
                key_epoch: epoch,
            }))
            .await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(d.stats().rekeyed.load(Ordering::SeqCst), 1);
    let (_, frame) = s.data_under("a", b"epoch one again", new_key, 1);
    s.write(frame).await;
    assert_eq!(text(&item(&mut items).await), "epoch one again");
}

// -- A holder change ------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slot_given_again_with_a_new_channel_id_replaces_the_old_and_tells_nothing() {
    let d = drive().await;
    let mut items = d.get(Trust::Prompt, latest());
    let open = d.read_open().await;
    let mut old = Sender::new(&d.host, "/ring/old", 111, 1, ChannelMode::Latest).await;
    d.tell(open.req, &old).await;
    let (_, frame) = old.data("a", b"old");
    old.write(frame).await;
    assert_eq!(text(&item(&mut items).await), "old");

    // The sender began a new channel for slot 1 (a new holder numbers its slots from 1 again).
    let mut new = Sender::new(&d.host, "/ring/new", 222, 1, ChannelMode::Latest).await;
    d.tell(open.req, &new).await;
    let (_, frame) = new.data("a", b"new");
    new.write(frame).await;
    let got = item(&mut items).await;
    assert_eq!(
        text(&got),
        "new",
        "the next thing told is the new channel's item"
    );
    assert_eq!(d.stats().replaced.load(Ordering::SeqCst), 1);
    // The old channel's ring is not read any more, and nothing was said of its end.
    let (_, frame) = old.data("a", b"from the old");
    old.write(frame).await;
    assert!(quiet(&mut items, Duration::from_millis(300)).await);
    assert_eq!(d.node.shared().reader.sessions(), 1);
}

/// The holder of `d` is lost and a new one (a script) is reached: the new holder's end.
async fn reach_new_holder(d: &Drive) -> App {
    d.holder.link.close(CloseWhy::Normal);
    d.node.lost().await;
    let (new_holder, new_end) = pair_with(peer_of("reader"), peer_of("the-new-holder"));
    let new_app = App::new(new_holder);
    let rebinding = {
        let node = d.node.clone();
        tokio::spawn(async move { node.rebind(Arc::new(new_end)).await })
    };
    let Record::Open(open_space) = new_app.recv().await else {
        panic!("rebind opens the space again");
    };
    new_app
        .send(super::node_kit::state_record(
            &space(),
            state_body(Right::Read),
        ))
        .await;
    new_app
        .send(Record::SpaceIs(super::wire::SpaceIs {
            req: open_space.req,
            space: space(),
        }))
        .await;
    rebinding.await.unwrap().expect("the new holder is reached");
    // Nothing is asked of the new holder until the `get` is polled.
    assert!(new_app.pending().await.is_empty());
    new_app
}

/// Poll `items` until `new_app` has been sent a `READ_OPEN`; what `items` told meanwhile is
/// returned with it.
async fn polled_until_reopened(
    items: &mut Items,
    new_app: &App,
) -> (ReadOpen, Vec<Result<String, GetNotice>>) {
    let mut told = Vec::new();
    let open = tokio::time::timeout(WAIT, async {
        loop {
            // A poll is what reopens the listener.
            tokio::select! {
                got = items.next() => told.push(match got.expect("open") {
                    Ok(got) => Ok(text(&got)),
                    Err(notice) => Err(notice),
                }),
                record = new_app.recv() => {
                    if let Record::ReadOpen(r) = record { return r }
                }
            }
        }
    })
    .await
    .expect("the listener asks again");
    (open, told)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_ring_of_a_lost_holder_ends_and_the_listener_asks_the_new_holder_again_with_holder_changed_first()
 {
    let d = drive().await;
    let mut items = d.get(Trust::Prompt, latest());
    let open = d.read_open().await;
    let mut old = Sender::new(&d.host, "/ring/lh", 121, 1, ChannelMode::Latest).await;
    d.tell(open.req, &old).await;
    let (_, frame) = old.data("a", b"before");
    old.write(frame).await;
    // One item is queued and not read when the holder is lost.
    let (_, frame) = old.data("b", b"queued");
    old.write(frame).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let new_app = reach_new_holder(&d).await;

    // The items queued are given first, then HolderChanged, and the new holder is asked.
    let (reopened, mut told) = polled_until_reopened(&mut items, &new_app).await;
    assert_ne!(reopened.req, open.req, "a new request id");
    assert_eq!(reopened.modes, latest());
    while told.len() < 3 {
        let next = tokio::time::timeout(WAIT, items.next())
            .await
            .expect("told")
            .expect("open");
        told.push(next.map(|got| text(&got)));
    }
    assert_eq!(
        told,
        [
            Ok("before".to_owned()),
            Ok("queued".to_owned()),
            Err(GetNotice::HolderChanged)
        ],
        "what the old holder gave comes first, then the notice"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_the_new_holder_does_not_give_again_lapses_after_the_resync_and_one_it_gives_does_not()
 {
    let d = drive().await;
    let mut items = d.get(Trust::Prompt, latest());
    let open = d.read_open().await;
    let mut kept = Sender::new(&d.host, "/ring/k1", 131, 1, ChannelMode::Latest).await;
    kept.device = n("/bob/kept");
    let mut gone = Sender::new(&d.host, "/ring/k2", 132, 1, ChannelMode::Latest).await;
    gone.device = n("/bob/gone");
    d.tell(open.req, &kept).await;
    d.tell(open.req, &gone).await;
    let new_app = reach_new_holder(&d).await;
    let (reopened, _) = polled_until_reopened(&mut items, &new_app).await;

    // The new holder gives one of the two again, at a ring of its own.
    let mut again = Sender::new(&d.host, "/ring/k1b", 131, 1, ChannelMode::Latest).await;
    again.device = n("/bob/kept");
    new_app.send(again.opened(reopened.req)).await;
    let ring = d.host.ring(&again.ring_name).unwrap();
    eventually("the new ring is read", || ring.attaches() >= 1).await;
    let (_, frame) = again.data("a", b"from the new holder");
    again.write(frame).await;
    let began = std::time::Instant::now();
    // The other is ended when the resync has passed, and only that one.
    let mut ended = None;
    let mut texts = Vec::new();
    tokio::time::timeout(WAIT, async {
        loop {
            match items.next().await.expect("open") {
                Ok(got) => texts.push(text(&got)),
                Err(GetNotice::LiveEnded(LiveEnd::Ended { writer, reason })) => {
                    ended = Some((writer, reason));
                    return;
                }
                Err(GetNotice::AuthorEnded { writer, reason, .. }) => {
                    ended = Some((writer, reason));
                    return;
                }
                Err(_) => {}
            }
        }
    })
    .await
    .expect("the session the new holder did not give ends");
    assert!(
        began.elapsed() >= RESYNC - Duration::from_millis(500),
        "{:?}",
        began.elapsed()
    );
    assert_eq!(ended, Some((n("/bob/gone"), EndReason::Lapsed)));
    assert!(
        texts.contains(&"from the new holder".to_owned()),
        "{texts:?}"
    );
    assert_eq!(d.stats().stale_ended.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_holder_that_names_an_id_another_channel_holds_takes_nothing_over() {
    let d = drive().await;
    let mut items = d.get(Trust::Prompt, latest());
    let open = d.read_open().await;
    let s = Sender::new(&d.host, "/ring/ih", 171, 1, ChannelMode::Latest).await;
    d.tell(open.req, &s).await;
    let new_app = reach_new_holder(&d).await;
    let (reopened, _) = polled_until_reopened(&mut items, &new_app).await;
    // The new holder names the same id for another slot of the sender: the id belongs to the
    // channel that holds it (it is in the clear in every frame), so nothing is taken over.
    let clash = Sender::new(&d.host, "/ring/ih2", 171, 2, ChannelMode::Latest).await;
    new_app.send(clash.opened(reopened.req)).await;
    eventually("the holder's say-so was refused", || {
        d.stats().id_held.load(Ordering::SeqCst) == 1
    })
    .await;
    let ring = d.host.ring(&clash.ring_name).unwrap();
    assert_eq!(ring.attaches(), 0, "its ring was not attached");
    assert_eq!(d.node.shared().reader.sessions(), 1, "the held one stands");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_get_dropped_after_a_rebind_closes_nothing_at_the_new_holder() {
    let d = drive().await;
    let items = d.get(Trust::Prompt, latest());
    let open = d.read_open().await;
    let s = Sender::new(&d.host, "/ring/dc", 161, 1, ChannelMode::Latest).await;
    d.tell(open.req, &s).await;
    let new_app = reach_new_holder(&d).await;
    // The listener opened its read at the old holder and has not asked the new one: dropping it
    // says nothing there (the old request id means nothing to it).
    drop(items);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        new_app.pending().await.is_empty(),
        "no READ_CLOSE for a read the new holder never saw"
    );
}

// -- The silence rule, back pressure -----------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn frames_no_checkpoint_covers_end_the_session_when_the_silence_rule_says_so_at_the_app() {
    let d = drive().await;
    let mut items = d.get(Trust::Prompt, reliable());
    let open = d.read_open().await;
    let mut s = Sender::new(&d.host, "/ring/q", 141, 1, ChannelMode::Reliable)
        .await
        .with_checkpoints(20);
    d.tell(open.req, &s).await;
    let (_, frame) = s.data("x", b"one");
    s.write(frame).await;
    assert_eq!(text(&item(&mut items).await), "one");
    // The sender goes silent (no checkpoint ever comes): the app's own maintenance pass ends the
    // session after 3 s, with no frame to say so.
    let began = std::time::Instant::now();
    match notice(&mut items).await {
        GetNotice::LiveEnded(LiveEnd::Ended { reason, .. }) => {
            assert!(
                matches!(reason, EndReason::Unverifiable { .. }),
                "{reason:?}"
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(
        began.elapsed() >= Duration::from_secs(2),
        "{:?}",
        began.elapsed()
    );
    eventually("the session is forgotten", || {
        d.node.shared().reader.sessions() == 0
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reader_that_does_not_read_stalls_the_ring_writer_and_nothing_is_dropped() {
    let d = drive().await;
    let mut items = d.get(Trust::Prompt, reliable());
    let open = d.read_open().await;
    let mut s = Sender::new(&d.host, "/ring/bp", 151, 1, ChannelMode::Reliable).await;
    d.tell(open.req, &s).await;
    const FRAMES: u32 = 600;
    let frames: Vec<Bytes> = (0..FRAMES)
        .map(|i| {
            let mut payload = vec![0u8; 4000];
            payload[..4].copy_from_slice(&i.to_be_bytes());
            s.data("x", &payload).1
        })
        .collect();
    let carrier = Arc::clone(&s.ring.carrier);
    let writing = tokio::spawn(async move {
        for frame in frames {
            carrier.send_stream(frame).await.expect("stream");
        }
    });
    // Nobody reads the `Items`: its 1 MiB fills, the lane stops taking frames, the ring's 32
    // slots fill, and the writer waits.
    tokio::time::sleep(Duration::from_millis(800)).await;
    let ring = d.host.ring(&s.ring_name).unwrap();
    let stalled = ring.published().1;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(ring.published().1, stalled, "the writer is not moving");
    assert!(
        !writing.is_finished() && stalled < u64::from(FRAMES),
        "{stalled}"
    );

    // Reading frees room, the writer goes on, and every message arrives in order.
    for i in 0..FRAMES {
        let next = tokio::time::timeout(WAIT, items.next())
            .await
            .expect("a message within 10 s")
            .expect("open");
        let got = next.expect("no notice: nothing was dropped or lost");
        assert_eq!(u32::from_be_bytes(got.bytes[..4].try_into().unwrap()), i);
    }
    tokio::time::timeout(WAIT, writing).await.unwrap().unwrap();
}

// -- The ring host's welcome gate -------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_welcome_queued_after_the_reader_attached_is_written_and_not_held_for_another_reader() {
    // The holder tells the author (`RECEIVER_ADDED`) and the reader (`READ_OPENED`) over two
    // links: the reader may attach before the author has queued the welcome. The gate is a state
    // (SHAPES-RING §9: the frame goes if an audience reader is attached), not a count of attaches
    // since the author was told.
    let host = Host::new();
    let s = Sender::new(&host, "/ring/g", 1, 1, ChannelMode::Reliable).await;
    let attached = CarrierHost::attach_ring(&host, &s.ring_name, s.ring.secret)
        .await
        .expect("the reader attaches");
    s.ring.carrier.receiver_added(s.id);
    let started = std::time::Instant::now();
    s.ring
        .carrier
        .send_stream(Bytes::from_static(b"welcome"))
        .await
        .unwrap();
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "the welcome waited {:?} for a reader that had attached",
        started.elapsed()
    );
    assert_eq!(host.ring(&s.ring_name).unwrap().published().1, 1);
    let crate::chan::carrier::RingItem::Frame(frame) = attached.reader.recv_stream().await else {
        panic!("the welcome frame");
    };
    assert_eq!(&frame[..], b"welcome");
}

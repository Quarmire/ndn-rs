//! What the tests share: a hub over a table-backed core and a connection that records, with no task
//! of its own (a test runs a pass when it wants one), and a sender made by hand that can say
//! anything whoever holds its keys could.

use std::cell::Cell;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use futures::{FutureExt, StreamExt};
use ndn_app::{AppError, Connection, LpInfo};
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::lp::{CachePolicyType, LpPacket, encode_lp_nack, is_lp_packet};
use ndn_packet::{Data, Interest, NackReason, Name, SignatureType};
use ndn_policy::{PolicyId, Signer};
use ndn_refusal::Refused;
use ndn_signer::{BoxFuture, PacketSigner};
use ndn_transport::side_header::SideHeader;
use ndn_transport::{FaceId, SideClass, SideKind, SideRefused};
use parking_lot::Mutex;
use tokio::sync::Notify;

use crate::aead::{Aead, FrameCipher};
use crate::api::{Channels, Got, Live, Message, Mode, Notice, Select};
use crate::bar::IngressBar;
use crate::carrier_kit::{Link, LinkConfig};
use crate::channels::{Asker, Opening};
use crate::checkpoint::{self, CheckpointKey};
use crate::control::Control;
use crate::core::table::{Signatures, Table};
use crate::core::{Core, Parties};
use crate::frame::{Header, seal};
use crate::items::Items;
use crate::key::ChannelKey;
use crate::limits::{MESSAGE_DEFAULT, STREAM_FRAME_DEFAULT};
use crate::message::{MessageWriter, OutMessage};
use crate::ring::frame_hash;
use crate::rt::Instant;
use crate::rx::Delivery;
use crate::sessions::{Answered, RecvSession};
use crate::task::Hub;
use crate::tx::TxChannel;
use crate::wire::{Bind, ChannelMode, SessionRecord, carrier};

pub(crate) fn policy_of(pid: &str) -> PolicyId {
    PolicyId {
        owner: "/alice".parse().unwrap(),
        pid: pid.parse().unwrap(),
    }
}

/// The collection of the tests.
pub(crate) fn policy() -> PolicyId {
    policy_of("/notes")
}

/// The key of `person`'s device `device`.
pub(crate) fn signer(person: &str, device: &str) -> Signer {
    let device = format!("{person}/{device}");
    Signer {
        key: format!("{device}/KEY/1").parse().unwrap(),
        key_digest: [0; 32],
        device: device.parse().unwrap(),
        person: person.parse().unwrap(),
    }
}

thread_local! {
    static BASE: Cell<Option<Instant>> = const { Cell::new(None) };
}

/// Where the clock of the tests begins (ms since 1970).
pub(crate) const EPOCH_MS: u64 = 1_700_000_000_000;

/// A world begins: the clock counts from here.
pub(crate) fn begin_clock() {
    BASE.set(Some(Instant::now()));
}

/// The time in ms, which goes with tokio's.
pub(crate) fn clock() -> u64 {
    let base = BASE.get().expect("a world began the clock");
    EPOCH_MS + Instant::now().saturating_duration_since(base).as_millis() as u64
}

/// Sleep until every other task has had its turn, `ms` later by tokio's (paused) clock.
pub(crate) async fn after(ms: u64) {
    tokio::time::sleep(Duration::from_millis(ms)).await;
}

/// A connection that keeps what is sent on it.
pub(crate) struct FakeConn {
    pub(crate) frame_max: AtomicUsize,
    pub(crate) stream: AtomicBool,
    pub(crate) sent: Mutex<Vec<(Bytes, SideClass)>>,
    pub(crate) barred: Mutex<Vec<u64>>,
    /// What a datagram is refused with while it is set.
    pub(crate) refuse: Mutex<Option<SideRefused>>,
    pub(crate) sink_limit: Mutex<Option<usize>>,
    incoming: Mutex<VecDeque<(Bytes, FaceId)>>,
    came: Notify,
    pub(crate) room: Notify,
    /// The prefixes registered, in order.
    pub(crate) prefixes: Mutex<Vec<Name>>,
    /// The packets sent since they were last taken.
    packets: Mutex<Vec<Bytes>>,
    arriving: Mutex<VecDeque<(Bytes, u64)>>,
    arrived: Notify,
    /// Faces of the forwarder with no ordered stream.
    pub(crate) datagrams_only: Mutex<Vec<u64>>,
    /// While set, a registration waits for it.
    pub(crate) registers: Mutex<Option<Arc<tokio::sync::Semaphore>>>,
    /// So many of the next data frames of the stream do not arrive.
    pub(crate) loses: Mutex<usize>,
    /// Something was sent.
    out: Notify,
    /// The forwarder is gone.
    ended: AtomicBool,
}

impl Default for FakeConn {
    fn default() -> Self {
        FakeConn {
            frame_max: AtomicUsize::new(STREAM_FRAME_DEFAULT),
            stream: AtomicBool::new(true),
            sent: Mutex::default(),
            barred: Mutex::default(),
            refuse: Mutex::default(),
            sink_limit: Mutex::default(),
            incoming: Mutex::default(),
            came: Notify::new(),
            room: Notify::new(),
            prefixes: Mutex::default(),
            packets: Mutex::default(),
            arriving: Mutex::default(),
            arrived: Notify::new(),
            datagrams_only: Mutex::default(),
            registers: Mutex::default(),
            loses: Mutex::default(),
            out: Notify::new(),
            ended: AtomicBool::new(false),
        }
    }
}

impl FakeConn {
    /// The forwarder goes: what came is still read, then nothing more.
    pub(crate) fn end(&self) {
        self.ended.store(true, Ordering::SeqCst);
        self.came.notify_one();
        self.arrived.notify_one();
    }

    fn is_ended(&self) -> bool {
        self.ended.load(Ordering::SeqCst)
    }

    /// The forwarder routed `frame` here, over its face `ingress`.
    pub(crate) fn route(&self, frame: Bytes, ingress: u64) {
        self.incoming.lock().push_back((frame, FaceId(ingress)));
        self.came.notify_one();
    }

    /// What was sent since the last call.
    pub(crate) fn take(&self) -> Vec<(Bytes, SideClass)> {
        std::mem::take(&mut *self.sent.lock())
    }

    /// `packet` came here from the forwarder, which got it over its face `ingress`.
    pub(crate) fn arrive(&self, packet: Bytes, ingress: u64) {
        self.arriving.lock().push_back((packet, ingress));
        self.arrived.notify_one();
    }

    /// The packets sent since the last call.
    pub(crate) fn take_packets(&self) -> Vec<Packet> {
        let sent = std::mem::take(&mut *self.packets.lock());
        sent.into_iter().map(Packet::read).collect()
    }
}

/// A packet a process sent.
#[derive(Debug)]
pub(crate) enum Packet {
    Interest(Bytes, Interest),
    /// A Data, with the channel its route label names.
    Data(Bytes, Data, Option<u64>),
    /// Why, which Interest, and the packet as it was sent.
    Nack(NackReason, Name, Bytes),
}

impl Packet {
    fn read(wire: Bytes) -> Packet {
        let mut label = None;
        let wire = if is_lp_packet(&wire) {
            let lp = LpPacket::decode(wire.clone()).unwrap();
            let inner = lp.fragment.expect("a packet in the frame");
            if let Some(nack) = lp.nack {
                let of = Interest::decode(inner).unwrap();
                return Packet::Nack(nack.reason.unwrap(), (*of.name).clone(), wire);
            }
            label = lp.side_route.map(|route| route.id);
            assert_eq!(lp.cache_policy, Some(CachePolicyType::NoCache));
            inner
        } else {
            wire
        };
        match Interest::decode(wire.clone()) {
            Ok(interest) => Packet::Interest(wire, interest),
            Err(_) => {
                let data = Data::decode(wire.clone()).unwrap();
                Packet::Data(wire, data, label)
            }
        }
    }
}

#[async_trait::async_trait]
impl Connection for FakeConn {
    async fn send(&self, wire: Bytes) -> Result<(), AppError> {
        self.packets.lock().push(wire);
        self.out.notify_one();
        Ok(())
    }
    async fn recv(&self) -> Option<Bytes> {
        self.recv_with_meta().await.map(|(packet, _)| packet)
    }
    async fn recv_with_meta(&self) -> Option<(Bytes, LpInfo)> {
        loop {
            let came = self.arrived.notified();
            if let Some((packet, face)) = self.arriving.lock().pop_front() {
                let info = LpInfo {
                    incoming_face_id: Some(FaceId(face)),
                    ..LpInfo::default()
                };
                return Some((packet, info));
            }
            if self.is_ended() {
                return None;
            }
            came.await;
        }
    }
    async fn register_prefix(&self, prefix: &Name) -> Result<(), AppError> {
        let waits = self.registers.lock().clone();
        if let Some(waits) = waits {
            waits.acquire().await.unwrap().forget();
        }
        if self.is_ended() {
            return Err(AppError::Closed);
        }
        self.prefixes.lock().push(prefix.clone());
        Ok(())
    }
    fn side_carries(&self, face: FaceId, class: SideClass) -> bool {
        class == SideClass::Datagram || !self.datagrams_only.lock().contains(&face.0)
    }
    fn side_frame_max(&self) -> usize {
        self.frame_max.load(Ordering::SeqCst)
    }
    fn side_carries_here(&self, class: SideClass) -> bool {
        class == SideClass::Datagram || self.stream.load(Ordering::SeqCst)
    }
    fn side_sink_limit(&self, _channel: u64) -> Option<usize> {
        *self.sink_limit.lock()
    }
    async fn send_side(&self, frame: Bytes, class: SideClass) -> Result<(), AppError> {
        self.sent.lock().push((frame, class));
        self.out.notify_one();
        Ok(())
    }
    fn try_send_side(&self, frame: Bytes, class: SideClass) -> Result<(), SideRefused> {
        if let Some(why) = self.refuse.lock().clone() {
            return Err(why);
        }
        self.sent.lock().push((frame, class));
        self.out.notify_one();
        Ok(())
    }
    async fn side_ready(&self) {
        self.room.notified().await;
    }
    async fn recv_side(&self) -> Option<(Bytes, FaceId)> {
        loop {
            let came = self.came.notified();
            if let Some(next) = self.incoming.lock().pop_front() {
                return Some(next);
            }
            if self.is_ended() {
                return None;
            }
            came.await;
        }
    }
    async fn side_quarantine(&self, face: FaceId) -> Result<Duration, AppError> {
        self.barred.lock().push(face.0);
        Ok(Duration::from_secs(60))
    }
}

/// Signs as one device: its signatures are entries in the table of who signed what.
pub(crate) struct TestSigner {
    me: Signer,
    all: Signatures,
    pub(crate) data: AtomicU64,
    pub(crate) interests: AtomicU64,
    /// While set, a signature waits for it.
    pub(crate) waits: Mutex<Option<Arc<tokio::sync::Semaphore>>>,
}

impl TestSigner {
    pub(crate) fn new(me: &Signer, all: &Signatures) -> Arc<TestSigner> {
        Arc::new(TestSigner {
            me: me.clone(),
            all: Arc::clone(all),
            data: AtomicU64::new(0),
            interests: AtomicU64::new(0),
            waits: Mutex::default(),
        })
    }

    async fn turn(&self) {
        let waits = self.waits.lock().clone();
        if let Some(waits) = waits {
            waits.acquire().await.unwrap().forget();
        }
    }

    fn signed(&self, wire: Bytes) -> Bytes {
        self.all.lock().insert(wire.clone(), self.me.clone());
        wire
    }
}

impl PacketSigner for TestSigner {
    fn key(&self) -> &Name {
        &self.me.key
    }
    fn sign<'a>(&'a self, data: DataBuilder) -> BoxFuture<'a, Result<Bytes, Refused>> {
        self.data.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            self.turn().await;
            let ed = SignatureType::SignatureEd25519;
            Ok(self.signed(data.sign_sync(ed, Some(&self.me.key), |_| vec![1; 64].into())))
        })
    }
    fn sign_many<'a>(
        &'a self,
        _data: Vec<DataBuilder>,
    ) -> BoxFuture<'a, Result<Vec<Bytes>, Refused>> {
        panic!("several packets were signed at once")
    }
    fn sign_interest<'a>(&'a self, i: InterestBuilder) -> BoxFuture<'a, Result<Bytes, Refused>> {
        self.interests.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            self.turn().await;
            let ed = SignatureType::SignatureEd25519;
            Ok(self.signed(i.sign_sync(ed, Some(&self.me.key), |_| vec![1; 64].into())))
        })
    }
}

/// A signer nobody may call here: it is asked once for an ask or an answer, never for a message.
pub(crate) struct NeverSigns(pub(crate) Name);

impl PacketSigner for NeverSigns {
    fn key(&self) -> &Name {
        &self.0
    }
    fn sign<'a>(&'a self, _data: DataBuilder) -> BoxFuture<'a, Result<Bytes, Refused>> {
        panic!("a packet was signed")
    }
    fn sign_many<'a>(
        &'a self,
        _data: Vec<DataBuilder>,
    ) -> BoxFuture<'a, Result<Vec<Bytes>, Refused>> {
        panic!("packets were signed")
    }
    fn sign_interest<'a>(&'a self, _i: InterestBuilder) -> BoxFuture<'a, Result<Bytes, Refused>> {
        panic!("an interest was signed")
    }
}

#[derive(Clone, Default)]
pub(crate) struct Bars(Arc<Mutex<Vec<u64>>>);

impl Bars {
    pub(crate) fn list(&self) -> Vec<u64> {
        self.0.lock().clone()
    }
}

impl IngressBar for Bars {
    fn bar(&self, ingress: u64) {
        self.0.lock().push(ingress);
    }
}

/// One process: its hub, what it asks, and what it sent.
pub(crate) struct World {
    pub(crate) core: Arc<Table>,
    pub(crate) conn: Arc<FakeConn>,
    pub(crate) bars: Bars,
    pub(crate) hub: Arc<Hub>,
    pub(crate) me: Signer,
}

/// Every test key stands this long (ms since 1970).
pub(crate) const FOREVER: u64 = u64::MAX;

impl World {
    /// The process of `me`, which knows what `core` says.
    pub(crate) fn of(core: &Arc<Table>, me: &Signer) -> World {
        core.i_am(me);
        let (conn, bars) = (Arc::new(FakeConn::default()), Bars::default());
        let hub = Hub::over(
            core.clone(),
            Arc::new(NeverSigns(me.key.clone())),
            conn.clone(),
            me.device.clone(),
            clock,
            Box::new(bars.clone()),
        );
        World {
            core: Arc::clone(core),
            conn,
            bars,
            hub,
            me: me.clone(),
        }
    }

    /// A core in which `writers` may write and `readers` read, each with the devices the tests
    /// use standing for ever.
    pub(crate) fn core(writers: &[&Signer], readers: &[&Signer]) -> Arc<Table> {
        begin_clock();
        let core = Arc::new(Table::default());
        for s in writers.iter().chain(readers) {
            core.key(s, Some(FOREVER));
        }
        core.set(&policy(), Some(parties(writers, readers)));
        core
    }

    /// Everything that is emitted in the collection.
    pub(crate) fn listen(&self) -> Items {
        self.listen_to(Select::Prefix(Name::root()))
    }

    pub(crate) fn listen_to(&self, what: Select) -> Items {
        let items = Items::open(&self.hub, &policy(), what).now_or_never();
        items.expect("the table waits for nothing")
    }

    /// One pass of the task, now.
    pub(crate) async fn pass(&self) -> Option<Instant> {
        self.hub.pass(Instant::now()).await
    }
}

pub(crate) fn parties(writers: &[&Signer], readers: &[&Signer]) -> Parties {
    let persons = |of: &[&Signer]| of.iter().map(|s| s.person.clone()).collect();
    Parties {
        writers: persons(writers),
        readers: persons(readers),
    }
}

/// What `items` has now, in words: `/path=payload@seq`, `lagged 3`, `retracted 5-7`, `ended 132`,
/// `over`.
pub(crate) fn told(items: &mut Items) -> Vec<String> {
    let mut out = Vec::new();
    while let Some(next) = items.next().now_or_never() {
        out.push(match next {
            Some(Ok(Got::Live(m))) => format!(
                "{}={}@{}",
                m.path,
                String::from_utf8_lossy(&m.bytes[..m.bytes.len().min(16)]),
                m.seq
            ),
            Some(Ok(Got::Kept(k))) => match k.value {
                Some(value) => format!("{} holds {}", k.path, String::from_utf8_lossy(&value)),
                None if k.version.is_some() => format!("{} hides something", k.path),
                None => format!("{} is empty", k.path),
            },
            Some(Err(Notice::KeptEnded { why })) => format!("kept ended {}", why.reason.n()),
            Some(Err(Notice::Lagged { missed })) => format!("lagged {missed}"),
            Some(Err(Notice::Retracted { from, to, .. })) => format!("retracted {from}-{to}"),
            Some(Err(Notice::SenderEnded { why, .. })) => format!("ended {}", why.reason.n()),
            None => {
                out.push("over".into());
                break;
            }
        });
    }
    out
}

/// The octets of the name `/<c>` for a one-letter `c`.
pub(crate) fn letter(c: u8) -> Bytes {
    Bytes::copy_from_slice(&[0x08, 0x01, c])
}

/// A bare message under `id`.
pub(crate) fn bare(id: u64, payload: &[u8]) -> OutMessage<'_> {
    OutMessage::new(id, payload)
}

/// A message that names itself.
pub(crate) fn named<'a>(id: u64, name: &'a [u8], payload: &'a [u8]) -> OutMessage<'a> {
    OutMessage {
        name: Some(name),
        ..OutMessage::new(id, payload)
    }
}

/// A sender's channel in the hands of whoever has its keys: what it, and anybody it gave the key,
/// can put in a frame.
pub(crate) struct Forge {
    pub(crate) id: u64,
    pub(crate) mode: ChannelMode,
    pub(crate) key: ChannelKey,
    pub(crate) epoch: u32,
    pub(crate) ckpt: CheckpointKey,
    pub(crate) aead: Aead,
    pub(crate) who: Signer,
    pub(crate) inst: &'static str,
    /// The names a session says are bound.
    pub(crate) table: Vec<Bind>,
    /// What a real sender's answer said: its checkpoint key and its terms.
    says: Option<([u8; 32], crate::tx::Terms)>,
}

impl Forge {
    pub(crate) fn new(mode: ChannelMode, who: &Signer) -> Forge {
        let ckpt = CheckpointKey::random();
        Forge {
            id: u64::from_be_bytes(ckpt.public()[..8].try_into().unwrap()),
            mode,
            key: ChannelKey::random(),
            epoch: 0,
            ckpt,
            aead: Aead::Aes256Gcm,
            who: who.clone(),
            inst: "i1",
            table: Vec::new(),
            says: None,
        }
    }

    /// The channel changes its key.
    pub(crate) fn rekey(&mut self) {
        self.key = ChannelKey::random();
        self.epoch += 1;
    }

    pub(crate) fn cipher(&self) -> FrameCipher {
        FrameCipher::new(&self.key.frame_key(self.id, self.epoch), self.aead)
    }

    pub(crate) fn data(&self, class: SideClass, seq0: u64, messages: &[OutMessage<'_>]) -> Bytes {
        let mut w = MessageWriter::new(
            class,
            self.id,
            self.epoch as u8,
            seq0,
            STREAM_FRAME_DEFAULT,
            256,
            MESSAGE_DEFAULT,
        )
        .unwrap();
        for m in messages {
            w.push(m).unwrap();
        }
        w.seal(&self.cipher()).unwrap()
    }

    /// `plain` as the plaintext of a frame of `kind`.
    pub(crate) fn sealed(
        &self,
        kind: SideKind,
        class: SideClass,
        seq0: u64,
        plain: &[u8],
    ) -> Bytes {
        let count = u8::from(kind == SideKind::Data);
        let header = Header::new(class, kind, self.id, self.epoch as u8, seq0, count).unwrap();
        seal(&self.cipher(), &header, plain).unwrap()
    }

    pub(crate) fn control(&self, seq0: u64, control: Control) -> Bytes {
        self.sealed(
            SideKind::Control,
            SideClass::Stream,
            seq0,
            &control.encode().unwrap(),
        )
    }

    pub(crate) fn bind(&self, seq0: u64, id: u64, name: &[u8]) -> Bytes {
        let name = Bytes::copy_from_slice(name);
        self.control(seq0, Control::Bind { id, name })
    }

    /// The checkpoint at `seq` for `[lo, hi)` that lists `frames`, signed by the channel's key.
    pub(crate) fn checkpoint(&self, seq: u64, lo: u64, hi: u64, frames: &[&Bytes]) -> Bytes {
        self.checkpoint_by(&self.ckpt, seq, lo, hi, frames)
    }

    /// [`Self::checkpoint`] signed by `key`.
    pub(crate) fn checkpoint_by(
        &self,
        key: &CheckpointKey,
        seq: u64,
        lo: u64,
        hi: u64,
        frames: &[&Bytes],
    ) -> Bytes {
        let entries: Vec<_> = frames
            .iter()
            .map(|f| (Header::decode(f).unwrap().seq0, frame_hash(f)))
            .collect();
        let record = checkpoint::sign(key, self.id, self.epoch, lo, hi, &entries).unwrap();
        self.sealed(SideKind::Checkpoint, SideClass::Stream, seq, &record)
    }

    pub(crate) fn sender(&self) -> Name {
        format!("{}/32=chan/{}", self.who.device, self.inst)
            .parse()
            .unwrap()
    }

    /// What a session of the channel says: its next sequence is `seq` and it lives for `lifetime`
    /// seconds.
    pub(crate) fn record(&self, seq: u64, lifetime: u64) -> SessionRecord {
        let mut record = SessionRecord {
            id: self.id,
            sender: self.sender(),
            policy: "/alice/32=pol/notes".parse().unwrap(),
            mode: self.mode,
            key_epoch: self.epoch,
            key_id: self.key.id(),
            wrap: Bytes::new(),
            aead: self.aead,
            ckpt_key: self.ckpt.public(),
            carriers: vec![carrier::DATAGRAM, carrier::STREAM],
            table: self.table.clone(),
            ckpt_ms: 20,
            window: None,
            lifetime,
            frame_max: 9_000,
            seq,
            certs: Vec::new(),
        };
        if let Some((key, terms)) = &self.says {
            record.ckpt_key = *key;
            record.ckpt_ms = terms.ckpt_ms;
            record.frame_max = terms.frame_max;
            record.seq = terms.seq;
        }
        record
    }

    /// That record as `world` judged it now.
    pub(crate) fn answer(&self, world: &World, record: SessionRecord) -> Answered {
        let epoch = world.core.epoch_of(&policy());
        Answered {
            record,
            policy: policy(),
            key: ChannelKey::from_bytes(*self.key.expose()),
            signer: self.who.clone(),
            until: Instant::now() + Duration::from_secs(1 << 24),
            judged: epoch(),
            epoch,
        }
    }

    /// `world` takes an answer of the channel, now.
    pub(crate) async fn join(&self, world: &World, seq: u64) -> Result<Arc<RecvSession>, Refused> {
        let answer = self.answer(world, self.record(seq, 3_600));
        world.hub.install(answer, true, Instant::now()).await
    }
}

/// A listener of one channel made by hand: Bob hears Alice's laptop.
pub(crate) struct Fx {
    pub(crate) world: World,
    pub(crate) ch: Forge,
    pub(crate) items: Items,
    pub(crate) session: Arc<RecvSession>,
}

impl Fx {
    /// The session says the channel's next sequence is 1.
    pub(crate) async fn new(mode: ChannelMode) -> Fx {
        let (alice, bob) = (signer("/alice", "laptop"), signer("/bob", "phone"));
        let world = World::of(&World::core(&[&alice, &bob], &[]), &bob);
        let ch = Forge::new(mode, &alice);
        let items = world.listen();
        let session = ch.join(&world, 1).await.unwrap();
        let _ = world.conn.take();
        Fx {
            world,
            ch,
            items,
            session,
        }
    }

    pub(crate) fn stats(&self) -> &crate::rx::RxStats {
        &self.world.hub.stats.rx
    }

    /// A frame came over face 7, now.
    pub(crate) async fn deliver(&self, frame: &Bytes) -> Delivery {
        self.deliver_from(frame, 7).await
    }

    pub(crate) async fn deliver_from(&self, frame: &Bytes, ingress: u64) -> Delivery {
        // A frame arrives in a buffer of its own.
        let frame = Bytes::copy_from_slice(frame);
        self.world.hub.deliver(frame, ingress, Instant::now()).await
    }

    /// Frames that must all be taken, in order.
    pub(crate) async fn take(&self, frames: &[&Bytes]) {
        for frame in frames {
            let done = self.deliver(frame).await;
            assert!(
                matches!(
                    done,
                    Delivery::Delivered { .. } | Delivery::Control | Delivery::Checkpoint
                ),
                "{done:?}"
            );
        }
    }

    pub(crate) fn told(&mut self) -> Vec<String> {
        told(&mut self.items)
    }

    pub(crate) fn rx(&self) -> Arc<crate::rx::ChannelRx> {
        self.world.hub.rx.channel(self.ch.id).expect("it received")
    }
}

/// Alice's laptop, which sends in one mode over a link, and whoever listens at its other end.
pub(crate) struct Sending {
    pub(crate) world: World,
    pub(crate) link: Arc<Link>,
    pub(crate) tx: Arc<TxChannel>,
    pub(crate) mode: ChannelMode,
}

/// The sender `me` of `hub` gives somebody the key of its channel `tx` in `p`: see
/// [`Sending::admit`].
pub(crate) fn admit(
    hub: &Arc<Hub>,
    p: &PolicyId,
    tx: &Arc<TxChannel>,
    mode: ChannelMode,
    me: &Signer,
    (who, anew, since): (&Signer, bool, Option<u64>),
) -> Forge {
    let now = Instant::now();
    let epoch = hub.core.epoch_of(p);
    let far = now + Duration::from_secs(1 << 24);
    let asker = Asker {
        signer: who,
        until: far,
        wanted: Duration::from_secs(3_600),
        new: anew,
    };
    let opening = Opening {
        task: Arc::clone(&hub.wake),
        judged: epoch(),
        epoch,
        until: far,
        sender: hub.me.clone(),
    };
    let at = opening.judged;
    hub.channels.open(p, mode, opening, now).unwrap();
    let given = hub.channels.admit(p, mode, &asker, at, now).unwrap();
    let terms = tx
        .welcome(given.fresh, given.claim, since, now)
        .expect("the welcome is not limited");
    Forge {
        id: given.send.id,
        mode,
        key: given.key,
        epoch: given.send.key_epoch,
        ckpt: CheckpointKey::random(),
        aead: tx.aead(),
        who: me.clone(),
        inst: "i1",
        table: terms.table.clone(),
        says: Some((given.send.ckpt.public(), terms)),
    }
}

/// Alice's laptop.
pub(crate) fn alice() -> Signer {
    signer("/alice", "laptop")
}

impl Sending {
    pub(crate) async fn new(mode: ChannelMode, cfg: LinkConfig) -> Sending {
        let me = alice();
        let world = World::of(&World::core(&[&me], &[&signer("/bob", "phone")]), &me);
        let link = Link::new(LinkConfig {
            datagram_capacity: 100_000,
            ..cfg
        });
        world.hub.tx.carrier.set(link.clone());
        let (_, tx) = world.hub.sender(&policy(), mode).await.unwrap();
        Sending {
            world,
            link,
            tx,
            mode,
        }
    }

    /// `who` asks, `anew` or not, for what came after `since`, and is given the key: what the
    /// session says, and the key.
    pub(crate) fn admit(&self, who: &Signer, anew: bool, since: Option<u64>) -> Forge {
        let (hub, me) = (&self.world.hub, &self.world.me);
        admit(hub, &policy(), &self.tx, self.mode, me, (who, anew, since))
    }

    /// A listener that asked now: its process, what it reads, and what it holds of the channel.
    pub(crate) async fn listener(&self, who: &Signer) -> (World, Items, Forge) {
        let bob = World::of(&World::core(&[&self.world.me], &[who]), who);
        let items = bob.listen();
        let held = self.admit(who, false, None);
        held.join(&bob, 0).await.unwrap();
        (bob, items, held)
    }

    /// The link carries to `to` whatever is on it, for as long as the returned guard is held.
    pub(crate) fn carry(&self, to: &World) -> Carry {
        let (link, hub) = (Arc::clone(&self.link), Arc::clone(&to.hub));
        Carry(tokio::spawn(async move {
            loop {
                let next = link.pop_datagram().or_else(|| link.pop_stream());
                match next {
                    Some(frame) => {
                        hub.deliver(frame, 7, Instant::now()).await;
                    }
                    None => after(1).await,
                }
            }
        }))
    }

    pub(crate) fn tx_stats(&self) -> &crate::tx::TxStats {
        &self.world.hub.tx.stats
    }

    /// Emit, which must not be refused.
    pub(crate) async fn emit(&self, path: &Name, bytes: &Bytes, mode: Mode) {
        self.tx
            .emit(path, bytes, mode, Instant::now())
            .await
            .expect("the emission is taken");
    }

    /// Emit in `Latest`, which never waits.
    pub(crate) fn put(&self, path: &Name, bytes: &Bytes) {
        let emission = self.tx.emit(path, bytes, Mode::Latest, Instant::now());
        let taken = emission.now_or_never().expect("Latest never waits");
        taken.expect("the emission is taken");
    }

    /// Until the sender has written everything.
    pub(crate) async fn written(&self) {
        for _ in 0..100_000 {
            if self.tx.is_idle() {
                return;
            }
            after(1).await;
        }
        panic!("the sender did not finish: {}", self.tx.lane_report());
    }
}

/// See [`Sending::carry`].
pub(crate) struct Carry(tokio::task::JoinHandle<()>);

impl Drop for Carry {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// One program of a device with everything running, over a connection of its own.
pub(crate) struct Peer {
    pub(crate) me: Signer,
    pub(crate) core: Arc<Table>,
    pub(crate) conn: Arc<FakeConn>,
    pub(crate) signer: Arc<TestSigner>,
    pub(crate) channels: Arc<Channels>,
    pub(crate) live: Live,
}

impl Peer {
    /// `me` in the collection of the tests, where `writers` write and `readers` read; every table
    /// of the world reads the signatures in `all`.
    pub(crate) async fn open(
        me: &Signer,
        writers: &[&Signer],
        readers: &[&Signer],
        all: &Signatures,
    ) -> Peer {
        let core = World::core(writers, readers);
        core.i_am(me);
        core.reads(all);
        let (conn, signer) = (Arc::new(FakeConn::default()), TestSigner::new(me, all));
        let device = me.device.clone();
        let channels = Channels::open(core.clone(), signer.clone(), conn.clone(), device, clock);
        let channels = channels.await.unwrap();
        let live = channels.at(&policy());
        Peer {
            me: me.clone(),
            core,
            conn,
            signer,
            channels,
            live,
        }
    }

    /// The name this program sends under, once it is registered.
    pub(crate) fn sender(&self) -> Option<Name> {
        let prefixes = self.conn.prefixes.lock();
        prefixes
            .iter()
            .find(|p| p.has_prefix(&self.me.device))
            .cloned()
    }
}

/// The forwarder between the connections of a world: it hands Interests to who registered their
/// names (a sync group's to all of them), answers back, and frames along the routes the sessions
/// set up. The face a packet comes in over at `conns[n]` from `conns[m]` is `100 + m`.
pub(crate) fn switch(conns: Vec<Arc<FakeConn>>) -> Carry {
    let mut asked: HashMap<Name, usize> = HashMap::new();
    let mut routes: HashMap<u64, (usize, Vec<usize>)> = HashMap::new();
    Carry(tokio::spawn(async move {
        loop {
            for (from, conn) in conns.iter().enumerate() {
                let face = 100 + from as u64;
                for packet in conn.take_packets() {
                    match packet {
                        Packet::Interest(wire, interest) => {
                            let wants = |c: &Arc<FakeConn>| {
                                let prefixes = c.prefixes.lock();
                                prefixes.iter().any(|p| interest.name.has_prefix(p))
                            };
                            let mut to = 0;
                            for (at, other) in conns.iter().enumerate() {
                                if at != from && wants(other) {
                                    other.arrive(wire.clone(), face);
                                    to += 1;
                                }
                            }
                            asked.insert((*interest.name).clone(), from);
                            if to == 0 {
                                conn.arrive(encode_lp_nack(NackReason::NoRoute, &wire), 1);
                            }
                        }
                        Packet::Data(wire, data, label) => {
                            if let Some(to) = asked.remove(&*data.name) {
                                if let Some(id) = label {
                                    routes.entry(id).or_insert((from, Vec::new())).1.push(to);
                                }
                                conns[to].arrive(wire, face);
                            }
                        }
                        Packet::Nack(_, name, wire) => {
                            if let Some(to) = asked.remove(&name) {
                                conns[to].arrive(wire, face);
                            }
                        }
                    }
                }
                for (frame, _) in conn.take() {
                    let header = SideHeader::parse(&frame).unwrap();
                    let Some((source, sinks)) = routes.get(&header.id()) else {
                        continue;
                    };
                    if header.kind() == SideKind::Up {
                        conns[*source].route(frame, face);
                    } else {
                        for sink in sinks {
                            let lost = {
                                let mut loses = conns[*sink].loses.lock();
                                let lost = *loses > 0
                                    && header.kind() == SideKind::Data
                                    && header.class() == SideClass::Stream;
                                *loses -= usize::from(lost);
                                lost
                            };
                            if !lost {
                                conns[*sink].route(frame.clone(), face);
                            }
                        }
                    }
                }
            }
            let sent = conns.iter().map(|c| Box::pin(c.out.notified()));
            futures::future::select_all(sent).await;
            after(1).await;
        }
    }))
}

/// Whether `frame` is a checkpoint.
pub(crate) fn is_checkpoint(frame: &Bytes) -> bool {
    Header::decode(frame).is_ok_and(|h| h.kind == SideKind::Checkpoint)
}

/// The next message, which must be one.
pub(crate) async fn next_message(items: &mut Items) -> Message {
    match items.next().await {
        Some(Ok(Got::Live(m))) => m,
        other => panic!("a message was due: {other:?}"),
    }
}

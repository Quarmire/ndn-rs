//! R9 through real nodes: a stock receiving `Node` asks the holder for a delegated channel, a
//! fake app seals frames with the key it was issued, and the holder signs the app's checkpoints
//! (SHAPES-RING stage 7). The receiver's code is the node's own; nothing of it is changed or
//! stood in for.

use std::sync::Arc;
use std::time::{Duration, Instant as StdInstant};

use bytes::Bytes;
use futures::FutureExt;
use ndn_foundation_types::Name;
use ndn_transport::{SideClass, SideKind};

use super::auth::Right;
use super::holder_delegate_tests::{Signed, limits, request, ringed, sign};
use super::holder_kit::{App, Attached, Rig as HolderRig, eventually};
use super::holder_tests::{octets, watch_all};
use super::limits::{DelegateLimits, DispatcherLimits};
use super::wire::{ChanOpen, ChanOpened, ChanState, ReceiverWelcome, Record, Secret};
use crate::chan::aead::FrameCipher;
use crate::chan::carrier::{CarrierHost, RingOffered};
use crate::chan::checkpoint;
use crate::chan::error::ChanError;
use crate::chan::frame::{Header, seal};
use crate::chan::key::ChannelKey;
use crate::chan::limits::MESSAGE_DEFAULT;
use crate::chan::message::{MessageWriter, OutMessage};
use crate::chan::ring::frame_hash;
use crate::chan::ring_kit::Host;
use crate::chan::rx::Delivery;
use crate::chan::rx_tests::{Rig as RxRig, handle, rig_of, shared};
use crate::chan::verbs::{GetOptions, Select, Trust};
use crate::chan::wire::{ChannelMode, Window};
use crate::node::Node;
use crate::node::tests::{space, world};
use crate::space::{Heap, PutOptions};
use crate::test_kit::n;

/// A holder (bob's node) with an attached fake app that holds a delegated channel, and a stock
/// receiver (carol's node).
struct Flow {
    rig: RxRig,
    _owner: Heap,
    holder: HolderRig,
    host: Arc<Host>,
    att: Attached,
    opened: ChanOpened,
    _offered: RingOffered,
    cipher: FrameCipher,
    /// The grant says `witness`: the app sends its list.
    witness: bool,
}

fn open_record(app: &App, ring: Name, offered: &RingOffered, mode: ChannelMode) -> Record {
    Record::ChanOpen(ChanOpen {
        req: app.req(),
        space: space(),
        mode,
        ring_name: ring,
        ring_secret: Secret(offered.secret),
        relay_secret: Secret(offered.relay_secret),
        frame_max: 1200,
    })
}

async fn flow(mode: ChannelMode, limits: DispatcherLimits) -> Flow {
    flow_with(mode, limits, false).await
}

/// `flow` with the app's grant saying `witness` (SHAPES-RING §6.5) or not.
async fn flow_with(mode: ChannelMode, limits: DispatcherLimits, witness: bool) -> Flow {
    let rig = rig_of(world(&["/alice/laptop", "/bob/phone", "/carol/tablet"]).await).await;
    let owner = shared(&rig).await;
    let host = Host::new();
    let bob = handle(&rig.nodes[1]);
    bob.attach_ring_host(Arc::new(Arc::clone(&host)));
    let holder = HolderRig::over(bob, None, limits);
    if witness {
        holder.auth.witnessed.lock().insert("app".into());
    }
    holder.auth.set("app", &[(space(), Right::Write)]);
    let att = holder.attach("app");
    let ring = n("/ring/1");
    let offered = CarrierHost::offer_ring(&host, &ring, 0, 1200)
        .await
        .expect("the host offers");
    let Record::ChanOpened(opened) = att
        .app
        .call(open_record(&att.app, ring, &offered, mode))
        .await
    else {
        panic!("CHAN_OPEN is answered");
    };
    let key = ChannelKey::from_bytes(opened.key.0);
    let cipher = FrameCipher::new(&key.frame_key(opened.id, opened.key_epoch), opened.aead);
    Flow {
        rig,
        _owner: owner,
        holder,
        host,
        att,
        opened,
        _offered: offered,
        cipher,
        witness,
    }
}

impl Flow {
    fn bob(&self) -> &Node {
        &self.rig.nodes[1]
    }

    fn carol(&self) -> &Node {
        &self.rig.nodes[2]
    }

    /// Carol asks bob for the channel of `mode` (in `slot`, from `since`).
    async fn ask(
        &self,
        mode: ChannelMode,
        slot: Option<u16>,
        since: Option<u64>,
    ) -> Result<Arc<crate::chan::sessions::RecvSession>, ChanError> {
        let space = space();
        self.carol()
            .inner
            .chan_ask_since(&space, self.bob().name(), mode, slot, since)
            .await
    }

    /// The app answers the next `CHAN_STATE_ASK` with `seq` and `window`; what else arrived
    /// first is returned. The request id of the ask is returned too.
    async fn answer_state(&self, seq: u64, window: Option<Window>) -> (u64, Vec<Record>) {
        let mut others = Vec::new();
        loop {
            match self.att.app.recv().await {
                Record::ChanStateAsk(ask) => {
                    assert_eq!(ask.id, self.opened.id);
                    self.att
                        .app
                        .send(Record::ChanState(ChanState {
                            req: ask.req,
                            id: ask.id,
                            seq,
                            table: vec![],
                            window,
                        }))
                        .await;
                    return (ask.req, others);
                }
                other => others.push(other),
            }
        }
    }

    /// A named message the app seals in the channel's key, as a frame of the stream class.
    fn data(&self, seq0: u64, letter: u8, payload: &[u8]) -> Bytes {
        let mut w = MessageWriter::new(
            SideClass::Stream,
            self.opened.id,
            self.opened.key_epoch as u8,
            seq0,
            1_200,
            1_200,
            MESSAGE_DEFAULT,
        )
        .unwrap();
        let name = [0x08, 0x01, letter];
        let mut m = OutMessage::new(u64::from(letter) + 1, payload);
        m.name = Some(&name);
        w.push(&m).unwrap();
        w.seal(&self.cipher).unwrap()
    }

    /// The checkpoint frame of `frames` over `[lo, hi)` at `seq0`, signed by the holder through
    /// `CKPT_SIGN`: the app sends the message and seals what comes back.
    async fn checkpoint(&self, seq0: u64, lo: u64, hi: u64, frames: &[(u64, &Bytes)]) -> Bytes {
        let entries: Vec<(u64, [u8; 16])> =
            frames.iter().map(|(s, f)| (*s, frame_hash(f))).collect();
        let r = request(
            &self.att.app,
            self.opened.id,
            self.opened.key_epoch,
            lo,
            hi,
            &entries,
            self.witness,
        );
        let Signed::Yes(signature) = sign(&self.att.app, r).await else {
            panic!("the holder signs an honest checkpoint");
        };
        let plaintext = checkpoint::sign_with(
            |_| Some(signature),
            self.opened.id,
            self.opened.key_epoch,
            lo,
            hi,
            &entries,
        )
        .unwrap();
        let header = Header::new(
            SideClass::Stream,
            SideKind::Checkpoint,
            self.opened.id,
            self.opened.key_epoch as u8,
            seq0,
            0,
        )
        .unwrap();
        seal(&self.cipher, &header, &plaintext).unwrap()
    }
}

fn verified() -> GetOptions {
    GetOptions {
        kept: false,
        trust: Trust::Verified,
        ..GetOptions::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_checkpoint_a_holder_signs_verifies_at_an_unchanged_receiver() {
    let f = flow(ChannelMode::Reliable, limits()).await;
    let carol = f.carol();
    let mut items = carol
        .space(&space())
        .unwrap()
        .get(Select::Prefix(Name::root()), verified())
        .expect("carol is a member");
    // A real ask: the holder fetches the app's state and answers a session.
    let (session, _) = tokio::join!(
        f.ask(ChannelMode::Reliable, None, None),
        f.answer_state(1, None)
    );
    let session = session.expect("the holder answers");
    assert_eq!(session.id(), f.opened.id);
    // The app seals two frames; a `Verified` reader holds them until a checkpoint covers them.
    let (a, b) = (f.data(1, b'a', b"one"), f.data(2, b'b', b"two"));
    assert_eq!(carol.deliver_frame(a.clone(), 7).await, Delivery::Deferred);
    assert_eq!(carol.deliver_frame(b.clone(), 7).await, Delivery::Deferred);
    assert!(
        items.next().now_or_never().is_none(),
        "nothing is delivered unverified"
    );
    // The holder signs the app's list; the receiver verifies it with the device key of the
    // session, as it verifies a checkpoint the device sealed itself.
    let cp = f.checkpoint(3, 1, 3, &[(1, &a), (2, &b)]).await;
    carol.deliver_frame(cp, 7).await;
    for (path, payload) in [(b'a', &b"one"[..]), (b'b', &b"two"[..])] {
        let got = tokio::time::timeout(Duration::from_secs(5), items.next())
            .await
            .expect("delivered once covered")
            .expect("open")
            .expect("an item, not a notice");
        assert_eq!(got.path, n(&format!("/{}", path as char)));
        assert_eq!(&got.bytes[..], payload);
    }
    assert_eq!(f.holder.dispatcher.stats().ckpt_signed, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_checkpoint_signed_for_other_frames_does_not_verify_them_at_the_receiver() {
    let f = flow(ChannelMode::Reliable, limits()).await;
    let carol = f.carol();
    let mut items = carol
        .space(&space())
        .unwrap()
        .get(Select::Prefix(Name::root()), verified())
        .unwrap();
    let (session, _) = tokio::join!(
        f.ask(ChannelMode::Reliable, None, None),
        f.answer_state(1, None)
    );
    session.unwrap();
    let (honest, forged) = (f.data(1, b'a', b"one"), f.data(1, b'a', b"FORGED"));
    // The app lists the honest frame, and a key holder slips in another at the same sequence.
    carol.deliver_frame(forged, 7).await;
    let cp = f.checkpoint(2, 1, 2, &[(1, &honest)]).await;
    carol.deliver_frame(cp, 7).await;
    let got = tokio::time::timeout(Duration::from_millis(500), items.next()).await;
    assert!(
        !matches!(&got, Ok(Some(Ok(g))) if &g.bytes[..] == b"FORGED"),
        "a frame the signed list does not hold is never delivered as the sender's: {got:?}"
    );
}

/// The faces the receiver is asked to bar.
#[derive(Default)]
struct Bars(parking_lot::Mutex<Vec<u64>>);

impl crate::chan::bar::IngressBar for Bars {
    fn bar(&self, ingress: u64) {
        self.0.lock().push(ingress);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_framing_attack_in_default_mode_is_a_mismatch_and_a_bar_and_the_witness_mode_has_none()
{
    use crate::chan::evidence::EvidenceKind;
    // Default mode: the app writes a frame to the ring and lists the hash of another at its
    // sequence. The holder, which reads no ring, signs the list; a stock receiver holds a
    // signature over a hash that is not the frame it took: a mismatch, with evidence, and the
    // face the frames came over is barred. That face is the holder's link, so the holder is
    // named for what its app did (the framing).
    let f = flow(ChannelMode::Reliable, limits()).await;
    let bars = Arc::new(Bars::default());
    f.carol().attach_bar(bars.clone());
    let mut items = f
        .carol()
        .space(&space())
        .unwrap()
        .get(Select::Prefix(Name::root()), verified())
        .unwrap();
    let (session, _) = tokio::join!(
        f.ask(ChannelMode::Reliable, None, None),
        f.answer_state(1, None)
    );
    session.unwrap();
    let (listed, written) = (f.data(1, b'a', b"one"), f.data(1, b'a', b"another"));
    f.carol().deliver_frame(written.clone(), 7).await;
    let cp = f.checkpoint(2, 1, 2, &[(1, &listed)]).await;
    f.carol().deliver_frame(cp, 7).await;
    assert_eq!(
        f.holder.dispatcher.stats().ckpt_signed,
        1,
        "the holder signed what the app listed"
    );
    eventually("the mismatch is evidence", || {
        !f.carol().channel_evidence().is_empty()
    })
    .await;
    let evidence = f.carol().channel_evidence();
    assert_eq!(evidence.len(), 1);
    assert_eq!(evidence[0].kind, EvidenceKind::Mismatch);
    assert_eq!(evidence[0].ingress, ndn_transport::FaceId(7));
    eventually("the face is barred", || bars.0.lock().as_slice() == [7]).await;
    let got = tokio::time::timeout(Duration::from_millis(300), items.next()).await;
    assert!(
        !matches!(&got, Ok(Some(Ok(g))) if &g.bytes[..] == b"another"),
        "the frame the signature does not list is not delivered as the sender's: {got:?}"
    );

    // Witness mode: the holder reads the ring itself, so the only list it signs is the frames
    // it read. The framing list is refused, and the list of what the ring carried is signed
    // and is no mismatch anywhere.
    let f = flow_with(ChannelMode::Reliable, limits(), true).await;
    let bars = Arc::new(Bars::default());
    f.carol().attach_bar(bars.clone());
    let mut items = f
        .carol()
        .space(&space())
        .unwrap()
        .get(Select::Prefix(Name::root()), verified())
        .unwrap();
    let (session, _) = tokio::join!(
        f.ask(ChannelMode::Reliable, None, None),
        f.answer_state(1, None)
    );
    session.unwrap();
    let (listed, written) = (f.data(1, b'a', b"one"), f.data(1, b'a', b"another"));
    f._offered
        .carrier
        .send_stream(written.clone())
        .await
        .expect("the app writes its frame to the ring");
    let r = request(
        &f.att.app,
        f.opened.id,
        f.opened.key_epoch,
        1,
        2,
        &[(1, frame_hash(&listed))],
        true,
    );
    assert_eq!(
        crate::attach::holder_delegate_tests::reason(sign(&f.att.app, r).await),
        super::error_map::CkptReason::ListDiffers,
        "a list that is not what the ring carried is not signed"
    );
    assert_eq!(f.holder.dispatcher.stats().ckpt_signed, 0);
    let cp = f.checkpoint(2, 1, 2, &[(1, &written)]).await;
    f.carol().deliver_frame(written.clone(), 7).await;
    f.carol().deliver_frame(cp, 7).await;
    let got = tokio::time::timeout(Duration::from_secs(5), items.next())
        .await
        .expect("delivered once covered")
        .expect("open")
        .expect("an item");
    assert_eq!(&got.bytes[..], b"another");
    assert!(f.carol().channel_evidence().is_empty(), "no mismatch");
    assert!(bars.0.lock().is_empty(), "no face is barred");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_session_of_a_delegated_channel_carries_s_author_slot_and_siblings_and_a_receiver_that_predates_them_still_verifies()
 {
    let f = flow(ChannelMode::Reliable, limits()).await;
    // A second app takes slot 2 of the same (space, mode).
    f.holder.auth.set("other", &[(space(), Right::Write)]);
    let other = f.holder.attach("other");
    let ring = n("/ring/2");
    let offered = CarrierHost::offer_ring(&f.host, &ring, 0, 1200)
        .await
        .unwrap();
    let Record::ChanOpened(second) = other
        .app
        .call(open_record(
            &other.app,
            ring,
            &offered,
            ChannelMode::Reliable,
        ))
        .await
    else {
        panic!("opened");
    };
    assert_eq!((f.opened.slot, second.slot), (1, 2));
    let (session, _) = tokio::join!(
        f.ask(ChannelMode::Reliable, None, None),
        f.answer_state(1, None)
    );
    let session = session.expect("the holder answers");
    let info = session.info();
    assert!(info.delegated, "the session says the channel is delegated");
    assert_eq!((info.slot, info.slots.clone()), (1, vec![1, 2]));
    // `S_AUTHOR` is the holder-keyed commitment of the channel id and the app's grant key id:
    // it names no app (a receiver cannot hash a list of names to find it), the holder recomputes
    // it from the issuance record of the channel, and another channel's differs.
    let delegate = f.holder.dispatcher.delegate().expect("R9 is enabled");
    let record = delegate
        .who_held(f.opened.id)
        .expect("the issuance is logged");
    assert_eq!(
        session.terms().author.unwrap(),
        delegate.commitment_of(&record)
    );
    // The sibling is asked by slot and answered by the other app.
    let sibling = async {
        loop {
            if let Record::ChanStateAsk(ask) = other.app.recv().await {
                other
                    .app
                    .send(Record::ChanState(ChanState {
                        req: ask.req,
                        id: ask.id,
                        seq: 1,
                        table: vec![],
                        window: None,
                    }))
                    .await;
                return;
            }
        }
    };
    let (sibling_session, _) = tokio::join!(f.ask(ChannelMode::Reliable, Some(2), None), sibling);
    let sibling_session = sibling_session.expect("slot 2 is answered");
    assert_eq!(sibling_session.info().slot, 2);
    assert_ne!(sibling_session.terms().author, session.terms().author);

    // A receiver that predates the three fields reads a session by skipping every even type it
    // does not know and refusing an odd one: all three are even, so it still verifies the Data
    // (the signature covers the whole content) and reads the rest as it always did.
    use crate::chan::wire::{
        CHAN_SESSION, S_AEAD, S_AUDIENCE_EPOCH, S_AUTHOR, S_CARRIER, S_CERT, S_CKPT_MS,
        S_FRAME_MAX, S_ID, S_KEY_EPOCH, S_KEY_ID, S_LIFETIME, S_MODE, S_SENDER, S_SEQ, S_SLOT,
        S_SLOTS, S_SPACE, S_TABLE, S_WINDOW, S_WRAP, SessionRecord,
    };
    let record = SessionRecord {
        id: 1,
        sender: n("/bob/phone"),
        space: space(),
        mode: ChannelMode::Reliable,
        key_epoch: 0,
        key_id: [0; 8],
        wrap: Bytes::from(vec![0; 80]),
        aead: crate::chan::aead::Aead::preferred(),
        carriers: vec![],
        table: vec![],
        ckpt_ms: 20,
        window: None,
        lifetime: 3600,
        audience_epoch: None,
        frame_max: 1200,
        seq: 1,
        slot: 1,
        slots: vec![1, 2],
        author: Some([7; 16]),
        certs: vec![],
    };
    let wire = record.encode().unwrap();
    let mut outer = ndn_tlv::TlvReader::new(wire);
    let (ty, body) = outer.read_tlv().unwrap();
    assert_eq!(ty, CHAN_SESSION);
    let old: [u64; 17] = [
        S_ID,
        S_SENDER,
        S_SPACE,
        S_MODE,
        S_KEY_EPOCH,
        S_KEY_ID,
        S_WRAP,
        S_AEAD,
        S_CARRIER,
        S_TABLE,
        S_CKPT_MS,
        S_WINDOW,
        S_LIFETIME,
        S_AUDIENCE_EPOCH,
        S_FRAME_MAX,
        S_SEQ,
        S_CERT,
    ];
    let mut fields = ndn_tlv::TlvReader::new(body);
    let mut skipped = Vec::new();
    while !fields.is_empty() {
        let (ty, _) = fields.read_tlv().unwrap();
        if !old.contains(&ty) {
            assert_eq!(
                ty % 2,
                0,
                "{ty:#06x} is unknown to an old receiver and critical"
            );
            skipped.push(ty);
        }
    }
    skipped.sort_unstable();
    assert_eq!(skipped, vec![S_AUTHOR, S_SLOT, S_SLOTS]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_asker_is_told_busy_when_the_app_does_not_answer_the_state_in_250_ms() {
    let f = flow(ChannelMode::Reliable, limits()).await;
    let carol = f.carol();
    let started = StdInstant::now();
    let err = carol
        .inner
        .chan_ask(&space(), f.bob().name(), ChannelMode::Reliable)
        .await
        .map(|_| ())
        .unwrap_err();
    let took = started.elapsed();
    assert!(
        matches!(
            err,
            ChanError::Refused {
                code: crate::chan::wire::RefusalCode::Busy,
                retry_ms: 250,
                ..
            }
        ),
        "told Busy, retry in 250 ms: {err:?}"
    );
    assert!(
        took >= Duration::from_millis(250) && took < Duration::from_secs(5),
        "the holder waited the bound, not less and not for ever: {took:?}"
    );
    // The place the ask took was given back, and nothing was queued for the app.
    assert_eq!(
        f.bob()
            .inner
            .chan
            .channels
            .receiver_count(&space(), ChannelMode::Reliable, f.opened.slot),
        0
    );
    let seen = f.att.app.pending().await;
    assert!(
        seen.iter()
            .any(|o| matches!(o.record, Record::ChanStateAsk(_)))
    );
    assert!(
        !seen
            .iter()
            .any(|o| matches!(o.record, Record::ReceiverAdded(_)))
    );
    // The app's answer after the bound is dropped and counted; the link stays.
    let Some(Record::ChanStateAsk(ask)) = seen.iter().find_map(|o| match &o.record {
        r @ Record::ChanStateAsk(_) => Some(r.clone()),
        _ => None,
    }) else {
        panic!("the ask was sent");
    };
    f.att
        .app
        .send(Record::ChanState(ChanState {
            req: ask.req,
            id: ask.id,
            seq: 1,
            table: vec![],
            window: None,
        }))
        .await;
    eventually("the late answer is counted", || {
        f.holder.dispatcher.stats().reply_dropped == 1
    })
    .await;
    assert!(!f.att.finished());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receiver_added_says_fresh_since_and_claim() {
    let f = flow(ChannelMode::Window, limits()).await;
    let carol = f.carol();
    let window = Some(Window {
        messages: 256,
        bytes: 1 << 20,
        ms: 10_000,
    });
    let welcome = |records: Vec<Record>| {
        records
            .into_iter()
            .find_map(|r| match r {
                Record::ReceiverAdded(a) => Some(a.welcome),
                _ => None,
            })
            .expect("the app is told of the receiver")
    };
    let ask = |since| f.ask(ChannelMode::Window, None, since);
    // A device that was not a receiver before: fresh.
    let (session, (_, mut seen)) = tokio::join!(ask(None), f.answer_state(1, window));
    let session = session.unwrap();
    seen.push(f.att.app.recv().await);
    assert_eq!(welcome(seen), ReceiverWelcome::Fresh);
    // A receiver that names a sequence to replay from: since.
    let (again, (_, mut seen)) = tokio::join!(ask(Some(7)), f.answer_state(1, window));
    again.unwrap();
    seen.push(f.att.app.recv().await);
    assert_eq!(welcome(seen), ReceiverWelcome::Since(7));
    // A listed device that let the session go and says it holds none: a claim.
    carol.inner.chan_let_go(&session);
    let (claim, (_, mut seen)) = tokio::join!(ask(None), f.answer_state(1, window));
    claim.unwrap();
    seen.push(f.att.app.recv().await);
    assert_eq!(welcome(seen), ReceiverWelcome::Claim);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_most_four_requests_are_outstanding_on_a_channel_and_the_rest_are_rate() {
    let t = ringed(DispatcherLimits {
        delegate: Some(DelegateLimits {
            witness_wait: Duration::from_millis(300),
            ..DelegateLimits::default()
        }),
        ..limits()
    })
    .await;
    t.bed.rig.auth.witnessed.lock().insert("w".into());
    t.grant("w", Right::Write);
    let w = t.bed.rig.attach("w");
    let (o, _ring) = t.opened(&w.app, "/ring/1").await;
    // A list that names a frame nobody wrote is waited for (the witness wait), so the requests
    // stay outstanding while the later ones arrive.
    let ghost = [(1u64, [9u8; 16])];
    let mut reqs = Vec::new();
    for _ in 0..6 {
        let r = request(&w.app, o.id, 0, 0, 2, &ghost, true);
        reqs.push(r.req);
        w.app.send(Record::CkptSign(r)).await;
    }
    for req in &reqs[4..] {
        let Record::CkptRefused(r) = w.app.answer_of(*req).await.record else {
            panic!("refused");
        };
        assert_eq!(
            r.reason,
            super::error_map::CkptReason::Rate,
            "the fifth and sixth"
        );
        assert!(r.retry_ms.is_some());
    }
    for req in &reqs[..4] {
        let Record::CkptRefused(r) = w.app.answer_of(*req).await.record else {
            panic!("refused");
        };
        assert_eq!(
            r.reason,
            super::error_map::CkptReason::ListDiffers,
            "answered in order"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ckpt_sign_is_not_delayed_behind_a_bulk_watch() {
    let t = ringed(DispatcherLimits {
        bulk_queue: 4 * 1024 * 1024,
        ..limits()
    })
    .await;
    t.grant("a", Right::Write);
    let item = 200 * 1024;
    let total = 60;
    for i in 0..total {
        t.bed
            .heap
            .put(
                &n(&format!("/k{i:02}")),
                octets(item, i as u8),
                PutOptions::default(),
            )
            .await
            .unwrap();
    }
    let a = t.bed.rig.attach("a");
    let (o, _ring) = t.opened(&a.app, "/ring/1").await;
    // The app does not read its stream: the bulk queue fills and the stream pauses.
    a.app.link.stall_recv(true);
    a.app.send(watch_all(a.app.req(), &space())).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let r = request(&a.app, o.id, 0, 0, 10, &[], false);
    a.app.send(Record::CkptSign(r)).await;
    // The holder reads the request and queues its answer while the stream waits behind the
    // app's stalled read.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let pulled = t.bed.rig.dispatcher.stats().items_sent;
    assert!(
        pulled < total as u64,
        "the stream is paused: {pulled} of {total} pulled"
    );
    a.app.link.stall_recv(false);
    // Read what the holder sends: the signature comes after at most the records already on their
    // way (the one in the writer's hand and the link's buffer), not after the stream.
    let started = StdInstant::now();
    let mut before = 0;
    loop {
        match a.app.recv().await {
            Record::CkptSigned(_) => break,
            _ => before += 1,
        }
    }
    // What the link already held when the app stalled (about nine records) is ahead of the
    // signature, as it is for anything; the 4 MiB (twenty items) of the bulk queue are not.
    assert!(
        before <= 15,
        "{before} records of the stream went before the signature"
    );
    assert!(
        started.elapsed() < Duration::from_millis(250),
        "the signature came in {:?}",
        started.elapsed()
    );
}

//! The attached app's reading half over a real holder (`SHAPES-RING.md` §10 stage 8, the read
//! side): real attached apps that emit and read, a real `Dispatcher`, the in-memory ring host,
//! and, for a remote sender, a real node that holds the session and a relay ring made for it.
//! What the scripted holder of `reader_tests` cannot show: the whole path from an app's `emit`
//! through its ring, the holder's checkpoint signature and a sibling's pipeline to an `Items`.
//!
//! Every wait is bounded.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use ndn_foundation_types::Name;
use ndn_security::Ed25519Signer;
use ndn_transport::{SideClass, SideKind};

use super::holder_delegate_tests::{Ringed, limits, ringed};
use super::holder_kit::{eventually, peer_of};
use super::holder_read_tests::{Author, grant_all, open_own_channel};
use super::link::CloseWhy;
use super::node::{AttachedConfig, AttachedNode};
use super::node_kit::{Linked, link_node_with};
use super::wire::Record;
use crate::chan::aead::{Aead, FrameCipher};
use crate::chan::checkpoint;
use crate::chan::frame::{Header, seal};
use crate::chan::items::Items;
use crate::chan::key::ChannelKey;
use crate::chan::limits::MESSAGE_DEFAULT;
use crate::chan::message::{MessageWriter, OutMessage};
use crate::chan::ring::frame_hash;
use crate::chan::sessions::EndReason;
use crate::chan::verbs::{
    EmitOptions, GetNotice, GetOptions, Got, Kind, LiveEnd, Modes, Select, Trust, Window,
};
use crate::chan::wire::ChannelMode;
use crate::node::tests::space;
use crate::space::Heap;
use crate::test_kit::n;

const WAIT: Duration = Duration::from_secs(10);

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

/// The next notice, within `WAIT`: the items queued before it are given first and skipped.
async fn notice(items: &mut Items) -> GetNotice {
    tokio::time::timeout(WAIT, async {
        loop {
            if let Err(notice) = items.next().await.expect("the stream is open") {
                return notice;
            }
        }
    })
    .await
    .expect("a notice within 10 s")
}

async fn quiet(items: &mut Items, within: Duration) -> bool {
    tokio::time::timeout(within, items.next()).await.is_err()
}

/// The next item of a `Trust::Verified` reader, the author emitting again every 100 ms until it
/// comes (within `WAIT`). **One emission is not promised a verified item**: a datagram that reaches
/// the sibling after the stream's checkpoint that lists it was verified is never judged
/// (channel.md §15.11, counted `unchecked`), and the session of a sender that then goes quiet ends
/// `Unverifiable` three seconds on. The ring of datagrams and the ring of the stream are read by
/// tasks of their own, so under load the checkpoint can be read first. What is promised is that
/// the emissions that follow are: the next checkpoint's range begins past the late frame and
/// clears it, and judges the ones that came in order.
async fn verified_item(items: &mut Items, author: &Heap) -> Got {
    tokio::time::timeout(WAIT, async {
        loop {
            author
                .emit(
                    &n("/x"),
                    Bytes::from_static(b"again"),
                    EmitOptions::latest(),
                )
                .await
                .expect("the author emits");
            match tokio::time::timeout(Duration::from_millis(100), items.next()).await {
                Ok(Some(Ok(got))) => return got,
                Ok(Some(Err(_notice))) => {}
                Err(_) => {}
                Ok(None) => panic!("the stream is open"),
            }
        }
    })
    .await
    .expect("a verified item within 10 s")
}

fn text(got: &Got) -> String {
    String::from_utf8_lossy(&got.bytes).into_owned()
}

fn emitted(got: &Got) -> (u16, bool) {
    match &got.kind {
        Kind::Emitted(e) => (e.slot, e.verified),
        other => panic!("an emission was expected: {other:?}"),
    }
}

fn everything() -> Select {
    Select::Prefix(Name::root())
}

// -- Real apps on one holder ------------------------------------------------------------------

struct Solo {
    t: Ringed,
}

impl Solo {
    async fn new() -> Solo {
        let t = ringed(limits()).await;
        grant_all(&t.bed.rig);
        Solo { t }
    }

    /// An attached app of this holder, its space open.
    async fn app(&self, name: &str) -> (Linked, Heap) {
        let device = self.t.bed.node.name().clone();
        let person = n("/alice");
        let linked = link_node_with(&self.t.bed.rig, name, |c| {
            *c = AttachedConfig::new(name).welcomed(person, device);
        });
        linked
            .node
            .attach_ring_host(Arc::new(Arc::clone(&self.t.host)));
        let heap = linked
            .node
            .open(&space())
            .await
            .expect("the grant names it");
        (linked, heap)
    }

    /// Wait for `n` readers to be attached to the rings of the host (in all).
    async fn readers(&self, n: u64) {
        eventually("the readers attached", || {
            self.t.host.all().iter().map(|r| r.attaches()).sum::<u64>() >= n
        })
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sibling_reads_the_origin_ring_pair_and_a_removed_member_stops_at_the_rekey() {
    let s = Solo::new().await;
    let (_a_link, a) = s.app("a1").await;
    let (_r_link, r) = s.app("r1").await;
    // One listener for both: a `Prompt` reader and a `Verified` one.
    let mut prompt = r
        .get(everything(), reading(Trust::Prompt, Modes::ALL))
        .unwrap();
    let mut verified = r
        .get(everything(), reading(Trust::Verified, Modes::ALL))
        .unwrap();
    // The first emission opens the channel; the holder pushes it to the sibling at once.
    a.emit(&n("/x"), Bytes::from_static(b"zero"), EmitOptions::latest())
        .await
        .expect("the first emission opens the channel");
    s.readers(1).await;
    a.emit(&n("/x"), Bytes::from_static(b"one"), EmitOptions::latest())
        .await
        .unwrap();

    let got = item(&mut prompt).await;
    // (the frame the first emission wrote may have been before the reader attached)
    let got = if text(&got) == "zero" {
        item(&mut prompt).await
    } else {
        got
    };
    assert_eq!(text(&got), "one");
    assert_eq!(got.path, n("/x"));
    assert_eq!(
        emitted(&got),
        (1, false),
        "slot 1, not yet the sender's by a checkpoint"
    );
    assert_eq!(got.author.writer, n("/alice/laptop"), "the holder's device");
    assert_eq!(got.author.by, n("/alice"));
    // The holder signs for the author, the sibling verifies from the key READ_OPENED gave it.
    let got = verified_item(&mut verified, &a).await;
    assert_eq!(
        emitted(&got),
        (1, true),
        "a checkpoint of the holder's key listed it"
    );

    // The person withdraws the sibling's right to read, and the channel is re-keyed.
    s.t.bed.rig.auth.set("r1", &[]);
    match notice(&mut prompt).await {
        GetNotice::LiveEnded(LiveEnd::NoPath { why }) => {
            assert!(why.contains("withdrew"), "{why}");
        }
        other => panic!("{other:?}"),
    }
    force_rekey(&s.t, ChannelMode::Latest, 1);
    a.emit(&n("/x"), Bytes::from_static(b"two"), EmitOptions::latest())
        .await
        .unwrap();
    assert!(
        quiet(&mut prompt, Duration::from_millis(500)).await,
        "the removed member reads nothing of the new key"
    );
}

/// The channel of `slot` of `mode` the holder issued is re-keyed (a receiver was admitted and
/// then no longer stands).
fn force_rekey(t: &Ringed, mode: ChannelMode, slot: u16) {
    use crate::chan::channels::Asker;
    let channels = &t.bed.node.inner.chan.channels;
    let (device, person, key) = (n("/bob/phone"), n("/bob"), n("/bob/phone/KEY"));
    let asker = Asker {
        device: &device,
        person: &person,
        key: &key,
        wanted: 3600,
        new: false,
        stream: true,
        slot: Some(slot),
    };
    channels
        .admit(
            &space(),
            mode,
            &asker,
            None,
            (0, 0),
            crate::rt::Instant::now(),
        )
        .expect("a receiver is admitted");
    channels.rejudged(&space(), (1, 1), None, crate::rt::Instant::now(), |_, _| {
        false
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sibling_reads_an_app_that_emits_in_all_three_modes() {
    let s = Solo::new().await;
    let (_a_link, a) = s.app("a1").await;
    let (_r_link, r) = s.app("r1").await;
    let mut items = r
        .get(everything(), reading(Trust::Prompt, Modes::ALL))
        .unwrap();
    let modes = [
        ("latest", EmitOptions::latest()),
        ("reliable", EmitOptions::reliable()),
        ("window", EmitOptions::window(Window::DEFAULT)),
    ];
    for (name, opts) in &modes {
        a.emit(
            &n(&format!("/open-{name}")),
            Bytes::from_static(b"."),
            *opts,
        )
        .await
        .unwrap();
    }
    s.readers(3).await;
    for (name, opts) in &modes {
        a.emit(
            &n(&format!("/{name}")),
            Bytes::from(name.to_string()),
            *opts,
        )
        .await
        .unwrap();
    }
    let mut seen = std::collections::BTreeSet::new();
    while seen.len() < 3 {
        let got = item(&mut items).await;
        if !got.path.to_string().starts_with("/open") {
            seen.insert(text(&got));
        }
    }
    assert_eq!(
        seen,
        ["latest", "reliable", "window"]
            .into_iter()
            .map(String::from)
            .collect()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_slot_is_pushed_to_a_sibling_at_once_and_an_ended_one_is_told() {
    let s = Solo::new().await;
    let (a1_link, a1) = s.app("a1").await;
    let (a2_link, a2) = s.app("a2").await;
    let (_r_link, r) = s.app("r1").await;
    let mut items = r
        .get(everything(), reading(Trust::Prompt, latest()))
        .unwrap();

    a1.emit(&n("/s"), Bytes::from_static(b"zero"), EmitOptions::latest())
        .await
        .unwrap();
    s.readers(1).await;
    a2.emit(&n("/s"), Bytes::from_static(b"zero"), EmitOptions::latest())
        .await
        .unwrap();
    s.readers(2).await;
    a1.emit(
        &n("/s"),
        Bytes::from_static(b"from one"),
        EmitOptions::latest(),
    )
    .await
    .unwrap();
    a2.emit(
        &n("/s"),
        Bytes::from_static(b"from two"),
        EmitOptions::latest(),
    )
    .await
    .unwrap();
    let mut slots = std::collections::BTreeMap::new();
    while slots.len() < 2 {
        let got = item(&mut items).await;
        if text(&got).starts_with("from") {
            slots.insert(emitted(&got).0, text(&got));
        }
    }
    assert_eq!(slots[&1], "from one");
    assert_eq!(slots[&2], "from two");

    // Slot 1 ends while slot 2 goes on: told as that slot's end; the last one ends the sender.
    drop(heapless(a1, a1_link));
    match notice(&mut items).await {
        GetNotice::AuthorEnded {
            writer,
            slot,
            reason,
        } => {
            assert_eq!((writer, slot), (n("/alice/laptop"), 1));
            assert_eq!(reason, EndReason::Closed);
        }
        other => panic!("{other:?}"),
    }
    drop(heapless(a2, a2_link));
    match notice(&mut items).await {
        GetNotice::LiveEnded(LiveEnd::Ended { writer, reason }) => {
            assert_eq!((writer, reason), (n("/alice/laptop"), EndReason::Closed));
        }
        other => panic!("{other:?}"),
    }
}

/// An app goes away: its handle and its node.
fn heapless(heap: Heap, linked: Linked) -> (Linked, AttachedNode) {
    drop(heap);
    let Linked { node, link } = linked;
    link.close(CloseWhy::Normal);
    (
        Linked {
            node: node.clone(),
            link,
        },
        node,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_that_dies_ends_its_channel_without_an_end_and_local_readers_are_told() {
    let s = Solo::new().await;
    let (a_link, a) = s.app("a1").await;
    let (_r_link, r) = s.app("r1").await;
    let mut items = r
        .get(everything(), reading(Trust::Prompt, latest()))
        .unwrap();
    a.emit(&n("/s"), Bytes::from_static(b"zero"), EmitOptions::latest())
        .await
        .unwrap();
    s.readers(1).await;
    let ring = s.t.host.all().pop().expect("the app's ring");
    let frames = ring.log().len();

    // Its connection to the holder is cut: no END is written (nobody could cover it).
    a_link.link.close(CloseWhy::Normal);
    match notice(&mut items).await {
        GetNotice::LiveEnded(LiveEnd::Ended { writer, reason }) => {
            assert_eq!((writer, reason), (n("/alice/laptop"), EndReason::Closed));
        }
        other => panic!("{other:?}"),
    }
    // The app writes some frames after `emit` returns (its own checkpoint pass), so what is
    // compared is the log from the moment the death was told: nothing is written after it,
    // an END least of all (nobody could cover it).
    let after = ring.log().len();
    assert!(after >= frames);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        ring.log().len(),
        after,
        "no frame was written after the app died"
    );
    assert_eq!(s.t.bed.rig.dispatcher.stats().read_end_sent, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn own_slots_are_never_read_twice() {
    let s = Solo::new().await;
    let (_a_link, a) = s.app("a1").await;
    let mut own = a
        .get(everything(), reading(Trust::Prompt, Modes::ALL))
        .unwrap();
    for i in 0..3u8 {
        a.emit(
            &n("/me"),
            Bytes::from(vec![b'0' + i]),
            EmitOptions::reliable(),
        )
        .await
        .unwrap();
    }
    let mut got = Vec::new();
    for _ in 0..3 {
        let g = item(&mut own).await;
        assert_eq!(
            emitted(&g),
            (1, true),
            "in process, before sealing: the sender's own"
        );
        got.push(text(&g));
    }
    assert_eq!(got, ["0", "1", "2"]);
    assert!(
        quiet(&mut own, Duration::from_millis(500)).await,
        "each emission is told once: the ring is not read"
    );
    assert_eq!(
        s.t.host.attach_calls.load(Ordering::SeqCst),
        0,
        "the app attached to no ring: its own slot is not told to it"
    );
    assert_eq!(s.t.bed.rig.dispatcher.stats().read_opened_sent, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_sibling_is_demoted_and_the_writers_reliable_channel_resumes() {
    let s = Solo::new().await;
    let (_a_link, a) = s.app("a1").await;
    let (_r_link, r) = s.app("r1").await;
    let mut items = r
        .get(
            everything(),
            reading(Trust::Prompt, Modes::only(ChannelMode::Reliable)),
        )
        .unwrap();
    a.emit(
        &n("/s"),
        Bytes::from_static(b"open"),
        EmitOptions::reliable(),
    )
    .await
    .unwrap();
    s.readers(1).await;
    let ring = s.t.host.all().pop().expect("the app's ring");
    // The sibling's reader stops taking stream frames: the writer waits for it as for any slow
    // reader (32 frames in the lane) and its frames stay queued.
    ring.allow_stream(0, Some(0));
    for i in 0..80u32 {
        a.emit(
            &n("/s"),
            Bytes::from(i.to_be_bytes().to_vec()),
            EmitOptions::reliable(),
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let stalled = ring.published().1;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        ring.published().1,
        stalled,
        "the writer waits for the reader that does not read"
    );
    assert!(stalled < 80, "{stalled} stream frames were taken");

    // The ring demotes it (the real host does after its bound): the writer goes on, and the
    // reader is told what it lost, then given what follows.
    ring.demote(0);
    ring.allow_stream(0, None);
    eventually("the writer resumes and writes what was queued", || {
        ring.published().1 > stalled
    })
    .await;
    let mut lagged = false;
    let mut last = None;
    tokio::time::timeout(WAIT, async {
        while let Some(next) = items.next().await {
            match next {
                Err(GetNotice::Lagged { missed }) => {
                    assert!(missed > 0);
                    lagged = true;
                }
                Ok(got) if got.bytes.len() == 4 => {
                    last = Some(u32::from_be_bytes(got.bytes[..4].try_into().unwrap()));
                    if last == Some(79) {
                        return;
                    }
                }
                _ => {}
            }
        }
    })
    .await
    .expect("the reader reads on to the last message");
    assert!(lagged, "what the demotion lost is told in its place");
}

// -- A hostile author ------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_frame_in_a_siblings_ring_is_evidence_to_the_holder_and_never_delivered_as_the_senders()
 {
    let t = ringed(limits()).await;
    grant_all(&t.bed.rig);
    let site = super::holder_read_tests::Site {
        rig: &t.bed.rig,
        host: &t.host,
    };
    // The author is a driver: it holds `K` (the holder issued it) and writes its ring itself.
    let fake: Author = site.author("a1", "/ring/fake", ChannelMode::Latest).await;
    let device = t.bed.node.name().clone();
    let linked = link_node_with(&t.bed.rig, "r1", |c| {
        *c = AttachedConfig::new("r1").welcomed(n("/alice"), device.clone());
    });
    linked.node.attach_ring_host(Arc::new(Arc::clone(&t.host)));
    let heap = linked.node.open(&space()).await.unwrap();
    let mut prompt = heap
        .get(everything(), reading(Trust::Prompt, latest()))
        .unwrap();
    let mut verified = heap
        .get(everything(), reading(Trust::Verified, latest()))
        .unwrap();
    let ring = t.host.ring(&fake.ring).expect("the author's ring");
    eventually("the reader attached", || ring.attaches() >= 1).await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let id = fake.opened.id;
    let key = ChannelKey::from_bytes(fake.opened.key.0);
    let epoch = fake.opened.key_epoch;
    let cipher = FrameCipher::new(&key.frame_key(id, epoch), fake.opened.aead);
    // A datagram a holder of `K` sealed, and a checkpoint that lists it, signed by a key that is
    // not the holder's.
    let seq = 5u64;
    let name = [0x08, 0x01, b'f'];
    let mut writer = MessageWriter::new(
        SideClass::Datagram,
        id,
        epoch as u8,
        seq,
        1200,
        1200,
        MESSAGE_DEFAULT,
    )
    .unwrap();
    let mut message = OutMessage::new(1, b"FORGED");
    message.name = Some(&name);
    writer.push(&message).unwrap();
    let frame = writer.seal(&cipher).unwrap();
    fake.offered
        .carrier
        .try_send_datagram(frame.clone())
        .unwrap();
    assert_eq!(
        text(&item(&mut prompt).await),
        "FORGED",
        "Prompt gives it, as a key holder's"
    );

    let eve = Ed25519Signer::from_seed(&[9; 32], n("/eve/phone/KEY/1"));
    let plaintext =
        checkpoint::sign(&eve, id, epoch, seq, seq + 1, &[(seq, frame_hash(&frame))]).unwrap();
    let header = Header::new(
        SideClass::Stream,
        SideKind::Checkpoint,
        id,
        epoch as u8,
        seq + 1,
        0,
    )
    .unwrap();
    fake.offered
        .carrier
        .send_stream(seal(&cipher, &header, &plaintext).unwrap())
        .await
        .unwrap();

    // The reader tells the holder; the holder proves it, counts and logs it, and does no more: a
    // reader holds the key, so its word bars no face and raises no alert, and the node's own
    // evidence log is the node's own receivers'. The ring is an app's of this device anyway.
    eventually("the holder recorded the report", || {
        t.bed.rig.dispatcher.stats().evidence_reported == 1
    })
    .await;
    assert!(t.bed.node.channel_evidence().is_empty());
    assert!(
        t.host.barred.lock().is_empty(),
        "an origin ring has no face to bar"
    );
    // The `Verified` reader is told the session ended; no forged item came before it.
    loop {
        match tokio::time::timeout(WAIT, verified.next())
            .await
            .expect("the Verified reader is told the session ended")
            .expect("open")
        {
            Ok(got) => panic!("nothing forged is delivered as the sender's: {got:?}"),
            Err(GetNotice::LiveEnded(_)) => break,
            Err(_) => {}
        }
    }
    assert!(matches!(
        notice(&mut prompt).await,
        GetNotice::LiveEnded(LiveEnd::Ended {
            reason: EndReason::BadCheckpoint { .. },
            ..
        })
    ));
    drop(linked);
}

// -- A remote sender through the relay ring -----------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attached_reader_of_a_remote_sender_reads_the_relay_ring_pair_with_both_classes() {
    let t = super::emit_tests::flow().await;
    let (alice, bob) = (t.rig.alice(), t.rig.bob());
    // (the node's channels send no checkpoints in a test until it is said)
    alice
        .inner
        .chan
        .checkpoints_off
        .store(false, std::sync::atomic::Ordering::SeqCst);
    open_own_channel(alice, ChannelMode::Latest);
    t.holder
        .auth
        .set("r1", &[(space(), super::auth::Right::Read)]);
    // The holder's node holds alice's session (it asked her); the relay ring is made for it when
    // an app reads it.
    let held = bob
        .ask_channel_in(&space(), alice.name(), ChannelMode::Latest)
        .await
        .expect("alice answers");
    let device = bob.name().clone();
    let linked = link_node_with(&t.holder, "r1", |c| {
        *c = AttachedConfig::new("r1").welcomed(n("/bob"), device.clone());
    });
    linked.node.attach_ring_host(Arc::new(Arc::clone(&t.host)));
    let heap = linked.node.open(&space()).await.unwrap();
    let mut prompt = heap
        .get(everything(), reading(Trust::Prompt, latest()))
        .unwrap();
    let mut verified = heap
        .get(everything(), reading(Trust::Verified, latest()))
        .unwrap();
    eventually("the relay ring is read", || {
        t.host.all().iter().any(|r| r.attaches() >= 1)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let ring = t
        .host
        .all()
        .into_iter()
        .find(|r| r.attaches() >= 1)
        .expect("the relay ring");
    // What the forwarder does for a relay ring: datagram frames into `D`, stream frames into
    // `S`. Here the frames are alice's: sealed under the key of the session the holder holds,
    // her checkpoints signed by her device key.
    let session = bob.inner.chan.sessions.get(held.channel).expect("held");
    let (key, epoch) = session.current_key().unwrap();
    let aead = session.terms().aead;
    let cipher = FrameCipher::new(&key.frame_key(held.channel, epoch), aead);
    let seq = session.seq();
    let name = [0x08, 0x01, b'r'];
    let mut writer = MessageWriter::new(
        SideClass::Datagram,
        held.channel,
        epoch as u8,
        seq,
        1200,
        1200,
        MESSAGE_DEFAULT,
    )
    .unwrap();
    let mut message = OutMessage::new(1, b"over the relay");
    message.name = Some(&name);
    writer.push(&message).unwrap();
    let frame = writer.seal(&cipher).unwrap();
    let carrier = t.host.ring_writer(&ring);
    carrier.try_send_datagram(frame.clone()).unwrap();
    let got = item(&mut prompt).await;
    assert_eq!(text(&got), "over the relay");
    assert_eq!(emitted(&got), (0, false));
    assert_eq!(got.author.writer, *alice.name(), "the remote sender");
    let told = tokio::time::timeout(Duration::from_millis(300), verified.next()).await;
    assert!(told.is_err(), "datagrams alone do not verify: {told:?}");

    let plaintext = checkpoint::sign(
        &*alice.inner.signer,
        held.channel,
        epoch,
        seq,
        seq + 1,
        &[(seq, frame_hash(&frame))],
    )
    .unwrap();
    let header = Header::new(
        SideClass::Stream,
        SideKind::Checkpoint,
        held.channel,
        epoch as u8,
        seq + 1,
        0,
    )
    .unwrap();
    carrier
        .send_stream(seal(&cipher, &header, &plaintext).unwrap())
        .await
        .unwrap();
    let got = item(&mut verified).await;
    assert_eq!(
        (text(&got), emitted(&got)),
        ("over the relay".to_owned(), (0, true)),
        "alice's own key, checked under the key the holder named, covered it"
    );
    drop(linked);
    let _ = (peer_of, Aead::preferred(), Record::Bye);
    let _ = open_own_channel;
}

// -- Promotion ---------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_attached_get_over_a_promoted_process_continues_on_the_nodes_own_channel() {
    use super::node_kit::{fake_holder, open_by_hand, state_body};
    use crate::node::tests::{boot, cfg, public, solo};
    let dev = solo().await;
    let (node, _) = boot(&dev, cfg()).await;
    let _held = node.create(&space(), public()).await.unwrap();
    let (attached, holder) = fake_holder("app");
    let heap = open_by_hand(
        &attached,
        &holder,
        &space(),
        state_body(super::auth::Right::Write),
    )
    .await;
    let mut items = heap
        .get(everything(), reading(Trust::Prompt, Modes::ALL))
        .unwrap();
    let Record::ReadOpen(_) = holder.recv().await else {
        panic!("the get listens at the holder");
    };
    drop(holder);
    attached.lost().await;
    attached
        .promote(&node)
        .await
        .expect("this process holds the node");

    // The sink moved to the node's receiver; the next emission is the node's own slot 0, read
    // in process and verified, after the notice that the holder changed.
    // (the sink moves to the node's receiver when the `get` is next polled)
    heap.emit(
        &n("/own"),
        Bytes::from_static(b"mine"),
        EmitOptions::latest(),
    )
    .await
    .expect("a held emission now");
    assert_eq!(notice(&mut items).await, GetNotice::HolderChanged);
    let got = item(&mut items).await;
    assert_eq!((text(&got), emitted(&got)), ("mine".to_owned(), (0, true)));
    assert!(
        node.inner
            .chan
            .channels
            .own_view(&space(), ChannelMode::Latest)
            .is_some(),
        "the node's own slot-0 channel sealed it"
    );
    assert_eq!(attached.shared().chan.open_count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_frame_in_a_relay_ring_is_refused_and_reported_and_nothing_is_barred_on_a_readers_word()
 {
    let t = super::emit_tests::flow().await;
    let (alice, bob) = (t.rig.alice(), t.rig.bob());
    alice
        .inner
        .chan
        .checkpoints_off
        .store(false, std::sync::atomic::Ordering::SeqCst);
    open_own_channel(alice, ChannelMode::Latest);
    t.holder
        .auth
        .set("r1", &[(space(), super::auth::Right::Read)]);
    let held = bob
        .ask_channel_in(&space(), alice.name(), ChannelMode::Latest)
        .await
        .expect("alice answers");
    let device = bob.name().clone();
    let linked = link_node_with(&t.holder, "r1", |c| {
        *c = AttachedConfig::new("r1").welcomed(n("/bob"), device.clone());
    });
    linked.node.attach_ring_host(Arc::new(Arc::clone(&t.host)));
    let heap = linked.node.open(&space()).await.unwrap();
    let mut verified = heap
        .get(everything(), reading(Trust::Verified, latest()))
        .unwrap();
    eventually("the relay ring is read", || {
        t.host.all().iter().any(|r| r.attaches() >= 1)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let ring = t
        .host
        .all()
        .into_iter()
        .find(|r| r.attaches() >= 1)
        .expect("the relay ring");
    let session = bob.inner.chan.sessions.get(held.channel).expect("held");
    let (key, epoch) = session.current_key().unwrap();
    let cipher = FrameCipher::new(&key.frame_key(held.channel, epoch), session.terms().aead);
    let seq = session.seq();
    let name = [0x08, 0x01, b'f'];
    let mut writer = MessageWriter::new(
        SideClass::Datagram,
        held.channel,
        epoch as u8,
        seq,
        1200,
        1200,
        MESSAGE_DEFAULT,
    )
    .unwrap();
    let mut message = OutMessage::new(1, b"FORGED");
    message.name = Some(&name);
    writer.push(&message).unwrap();
    let frame = writer.seal(&cipher).unwrap();
    let carrier = t.host.ring_writer(&ring);
    carrier.try_send_datagram(frame.clone()).unwrap();
    // A checkpoint a holder of the key sealed, signed by a key that is not alice's.
    let eve = Ed25519Signer::from_seed(&[9; 32], n("/eve/phone/KEY/1"));
    let plaintext = checkpoint::sign(
        &eve,
        held.channel,
        epoch,
        seq,
        seq + 1,
        &[(seq, frame_hash(&frame))],
    )
    .unwrap();
    let header = Header::new(
        SideClass::Stream,
        SideKind::Checkpoint,
        held.channel,
        epoch as u8,
        seq + 1,
        0,
    )
    .unwrap();
    carrier
        .send_stream(seal(&cipher, &header, &plaintext).unwrap())
        .await
        .unwrap();

    // The holder proves the report, counts and logs it, and does not bar the route: the frame
    // reached the reader through a relay ring, and a reader holds the key (the report proves a
    // holder of the key made the frame, not that the link did). The reader's own receiver still
    // refuses the frame, and the session ends below.
    eventually("the holder recorded the report", || {
        t.holder.dispatcher.stats().evidence_reported == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        t.host.barred.lock().is_empty(),
        "no route is barred on a reader's word"
    );
    assert!(t.rig.bob().channel_evidence().is_empty());
    loop {
        match tokio::time::timeout(WAIT, verified.next())
            .await
            .expect("told that the session ended")
            .expect("open")
        {
            Ok(got) => panic!("nothing forged is delivered as the sender's: {got:?}"),
            Err(GetNotice::LiveEnded(_)) => break,
            Err(_) => {}
        }
    }
    drop(linked);
}

// -- The holds of the emit side: promotion, demotion, a new holder ------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_next_emit_after_promote_is_sealed_by_the_nodes_own_slot_0() {
    use super::node_kit::{open_by_hand, state_body};
    use crate::node::tests::{boot, cfg, public, solo};
    let dev = solo().await;
    let (node, _) = boot(&dev, cfg()).await;
    let _held = node.create(&space(), public()).await.unwrap();
    let (holder_end, app_end) = super::test_kit::pair_with(peer_of("app"), peer_of("the-holder"));
    let attached = AttachedNode::new(
        Arc::new(app_end),
        AttachedConfig::new("app").welcomed(n("/bob"), n("/bob/phone")),
    );
    let holder = super::holder_kit::App::new(holder_end);
    let host = crate::chan::ring_kit::Host::new();
    attached.attach_ring_host(Arc::new(Arc::clone(&host)));
    let heap = open_by_hand(
        &attached,
        &holder,
        &space(),
        state_body(super::auth::Right::Write),
    )
    .await;
    // A channel the holder issued (slot 1): the first emit opens it.
    let emitting = {
        let heap = heap.clone();
        tokio::spawn(async move {
            heap.emit(&n("/a"), Bytes::from_static(b"1"), EmitOptions::reliable())
                .await
        })
    };
    let Record::ChanOpen(open) = holder.recv().await else {
        panic!("the first emit sends CHAN_OPEN");
    };
    holder
        .send(super::emit_tests::opened(open.req, 7, false, 3_600_000))
        .await;
    emitting.await.unwrap().expect("the open is answered");
    assert_eq!(attached.shared().chan.open_count(), 1);
    drop(holder);
    attached.lost().await;
    assert_eq!(
        attached.shared().chan.open_count(),
        0,
        "the holder's channel ended with the link"
    );
    attached
        .promote(&node)
        .await
        .expect("this process holds the node");

    let mut own = heap
        .get(everything(), reading(Trust::Verified, Modes::ALL))
        .unwrap();
    heap.emit(&n("/a"), Bytes::from_static(b"2"), EmitOptions::reliable())
        .await
        .expect("a held emission");
    let got = item(&mut own).await;
    assert_eq!((text(&got), emitted(&got)), ("2".to_owned(), (0, true)));
    let slots = node.inner.chan.channels.modes(&space());
    assert!(
        slots
            .iter()
            .any(|(mode, slots)| *mode == ChannelMode::Reliable && slots == &vec![0]),
        "the node's own channel is slot 0 only: {slots:?}"
    );
    assert_eq!(attached.shared().chan.open_count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn demote_part_one_ends_the_nodes_delegated_channels_on_a_node_with_a_remote_sealer() {
    let t = ringed(limits()).await;
    grant_all(&t.bed.rig);
    let s = Solo { t };
    let (a_link, a) = s.app("a1").await;
    a.emit(&n("/a"), Bytes::from_static(b"1"), EmitOptions::reliable())
        .await
        .unwrap();
    let node = &s.t.bed.node;
    assert!(
        !node.inner.chan.channels.modes(&space()).is_empty(),
        "the node holds a channel whose sealer is the app's"
    );
    assert_eq!(s.t.bed.rig.dispatcher.stats().channels, 1);
    // The program tells the apps the holder is leaving, and lets the connection end.
    assert_eq!(s.t.bed.rig.dispatcher.holder_leaving(), 1);
    a_link.link.close(CloseWhy::Normal);
    eventually("the dispatcher's run ended", || node.inner.links() == 0).await;
    let attached = node
        .demote(AttachedConfig::new("editor"))
        .await
        .expect("no connection is served and nothing is left that cannot move");
    assert!(
        node.inner.chan.channels.spaces().is_empty(),
        "the delegated channel is gone from the node"
    );
    assert_eq!(s.t.bed.rig.dispatcher.stats().channels, 0);
    let _ = attached;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_holder_less_apps_channel_is_replaced_after_rebind() {
    use super::node_kit::relink;
    let s = Solo::new().await;
    let (a_link, a) = s.app("a1").await;
    a.emit(&n("/a"), Bytes::from_static(b"1"), EmitOptions::reliable())
        .await
        .unwrap();
    assert_eq!(a_link.node.shared().chan.open_count(), 1);
    // The holder is lost: the channel ends with no END; a new holder is reached.
    a_link.link.close(CloseWhy::Normal);
    a_link.node.lost().await;
    assert_eq!(a_link.node.shared().chan.open_count(), 0);
    eventually("the old ring is closed", || {
        s.t.host.delegated_closed.load(Ordering::SeqCst) == 1
    })
    .await;
    a_link
        .node
        .rebind(relink(&s.t.bed.rig, "a1"))
        .await
        .expect("the holder is reached again");
    a.emit(&n("/a"), Bytes::from_static(b"2"), EmitOptions::reliable())
        .await
        .expect("the next emit opens a new channel");
    assert_eq!(a_link.node.shared().chan.open_count(), 1);
    assert_eq!(
        s.t.host.delegated_calls.load(Ordering::SeqCst),
        2,
        "a new ring"
    );
    assert_eq!(
        a_link
            .node
            .shared()
            .chan
            .stats
            .opened
            .load(Ordering::SeqCst),
        2,
        "a new channel, a new id"
    );
}

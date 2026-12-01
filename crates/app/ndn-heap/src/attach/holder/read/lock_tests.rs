//! The lock order of the reading half (see the module docs of `read`): a read's `told` and the
//! connection's `st` are never held across each other, and the callbacks the node makes under
//! its own locks only queue. Each case holds one lock itself, as the thread that holds it in the
//! wedge does, and shows what the code does on the other side of it: a thread that waits for
//! `told` holds no `st`, a thread that waits for `st` holds no `told`, and a callback that the
//! channel table makes does not wait for either.

use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;

use ndn_foundation_types::Name;
use ndn_transport::FaceId;

use super::super::conn::Conn;
use super::{Read, Reading};
use crate::attach::holder_delegate_tests::{limits, ringed};
use crate::attach::holder_kit::Attached;
use crate::attach::holder_read_tests::{Author, Site, grant_all};
use crate::attach::wire::{Evidence, ReadOpen, ReadOpened, Record};
use crate::chan::evidence::{ChannelEvidence, EvidenceKind};
use crate::chan::key::ChannelKey;
use crate::chan::verbs::{Modes, Trust};
use crate::chan::wire::ChannelMode;
use crate::error::Timestamp;
use crate::node::tests::space;

/// How long a thread that must not wait is given: far more than any lock is held for.
const PATIENCE: Duration = Duration::from_millis(700);

struct Lined {
    // (held so the holder, its host and the apps live as long as the case)
    _t: crate::attach::holder_delegate_tests::Ringed,
    _author: Author,
    reader: Attached,
    opened: ReadOpened,
    reading: Arc<Reading>,
    read: Arc<Read>,
    conn: Arc<Conn>,
}

/// A reader that listens and has been told a sibling's slot: its read's `told` holds one entry.
async fn lined() -> Lined {
    let t = ringed(limits()).await;
    grant_all(&t.bed.rig);
    let site = Site {
        rig: &t.bed.rig,
        host: &t.host,
    };
    let reader = t.bed.rig.attach("reader");
    reader
        .app
        .send(Record::ReadOpen(ReadOpen {
            req: reader.app.req(),
            space: space(),
            sender: None,
            modes: Modes::only(ChannelMode::Latest),
            prefix: Name::root(),
            trust: Trust::Prompt,
            slot: None,
        }))
        .await;
    let author = site.author("a1", "/ring/lock", ChannelMode::Latest).await;
    let Record::ReadOpened(opened) = reader.app.recv().await else {
        panic!("the sibling's slot is told to the listener");
    };
    let reading = t
        .bed
        .rig
        .dispatcher
        .shared
        .reading
        .clone()
        .expect("R9 is enabled");
    let read = reading
        .reads_where(|_| true)
        .into_iter()
        .next()
        .expect("the listener's read is live");
    let conn = read.conn.upgrade().expect("its connection is up");
    Lined {
        _t: t,
        _author: author,
        reader,
        opened,
        reading,
        read,
        conn,
    }
}

fn evidence(channel: u64, sender: &Name) -> Evidence {
    Evidence {
        id: channel,
        evidence: ChannelEvidence::new(
            EvidenceKind::Mismatch,
            channel,
            sender.clone(),
            0,
            7,
            bytes::Bytes::from_static(&[1; 60]),
            FaceId(9_001),
            bytes::Bytes::from_static(&[2; 60]),
            Timestamp(1),
        ),
    }
}

/// Run `f` on a thread of its own (inside the runtime) and say whether it returned in time.
fn returns(f: impl FnOnce() + Send + 'static) -> mpsc::Receiver<()> {
    let handle = tokio::runtime::Handle::current();
    let (done, finished) = mpsc::channel();
    std::thread::spawn(move || {
        let _entered = handle.enter();
        f();
        let _ = done.send(());
    });
    finished
}

/// A reader's `EVIDENCE` waits for a `told` another thread holds. It must not hold `st` while it
/// waits: the thread that holds `told` is on its way to `st` (it sends the record it builds).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn evidence_that_waits_for_told_holds_no_st() {
    let l = lined().await;
    let told = l.read.told.lock();
    let (conn, id) = (Arc::clone(&l.conn), l.opened.id);
    let sender = l.opened.sender.clone();
    let finished = returns(move || conn.evidence(evidence(id, &sender)));
    // Let it run into `told`: it is blocked there (or has not started), never past it.
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        l.conn.st.try_lock_for(PATIENCE).is_some(),
        "EVIDENCE holds the connection's `st` while it waits for a read's `told`: the thread \
         that holds `told` and waits for `st` makes a deadlock of two"
    );
    assert!(finished.try_recv().is_err(), "it still waits for told");
    drop(told);
    finished
        .recv_timeout(Duration::from_secs(5))
        .expect("EVIDENCE finishes once told is free");
}

/// A record for a reader is queued on its connection (`st`) with no `told` held: a thread that
/// waits for `st` leaves `told` free for the loop thread's `EVIDENCE` to take.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_is_sent_with_told_held() {
    let l = lined().await;
    let st = l.conn.st.lock();
    let (reading, id) = (Arc::clone(&l.reading), l.opened.id);
    let _ = returns(move || reading.local_rekeyed(id, &ChannelKey::random(), 9));
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        l.read.told.try_lock_for(PATIENCE).is_some(),
        "a record is sent to the app with the read's `told` held, while the connection's `st` \
         is taken by someone else: the loop thread that takes `told` under `st` is the other \
         half of a deadlock"
    );
    drop(st);
    // And the re-key is told once `st` is free.
    let Record::ReadRekey(rekey) = l.reader.app.recv().await else {
        panic!("the re-key follows");
    };
    assert_eq!((rekey.id, rekey.key_epoch), (l.opened.id, 9));
}

/// The channel table tells a re-key under its own lock: the callback queues and returns, whoever
/// holds a read's `told`, so the table is never held by a reader's lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rekey_told_by_the_table_does_not_wait_for_a_read() {
    let l = lined().await;
    let told = l.read.told.lock();
    let (reading, id) = (Arc::clone(&l.reading), l.opened.id);
    let finished = returns(move || reading.local_rekeyed(id, &ChannelKey::random(), 9));
    assert!(
        finished.recv_timeout(PATIENCE).is_ok(),
        "the re-key callback waits for a read's `told`: the channel table's lock is held across \
         it, and the whole node's channels wait with it"
    );
    drop(told);
}

/// A session the codec refuses to tell (a field out of its bounds: a remote sender's window, its
/// lifetime) used to leave the read with the session marked told and nothing sent: it waited for
/// a `READ_OPENED` or a `READ_END` that never came. The read is told `READ_END` for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_the_codec_refuses_to_tell_is_ended_for_the_reader_not_dropped() {
    use crate::attach::error_map::EndReason;

    let l = lined().await;
    let mut bad = l.opened.clone();
    bad.id ^= 0x55;
    bad.lifetime = 0;
    assert!(Record::ReadOpened(bad.clone()).encode().is_err());
    l.read
        .told
        .lock()
        .insert(bad.id, super::Told::Local { slot: bad.slot });
    l.read.post(Record::ReadOpened(bad.clone()));
    l.reading.deliver(&l.read);

    let Record::ReadEnd(end) = l.reader.app.recv().await else {
        panic!("the reader is told the session ended");
    };
    assert_eq!(
        (end.id, end.slot, end.reason),
        (Some(bad.id), Some(bad.slot), EndReason::SenderGone)
    );
    assert!(
        !l.read.told.lock().contains_key(&bad.id),
        "and the holder forgets it"
    );
}

/// A remote sender chooses its channel id; the ids `told` and `touched` are keyed by must not be
/// shared with a channel of this device. A live channel of an app is local, and an id nobody
/// holds is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_id_of_a_channel_of_this_device_is_known_to_the_reading_half() {
    let l = lined().await;
    assert!(l.reading.is_local_id(l.opened.id));
    assert!(!l.reading.is_local_id(l.opened.id ^ 0xA5A5));
}

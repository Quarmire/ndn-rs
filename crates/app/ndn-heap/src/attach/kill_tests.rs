//! `no_acknowledged_put_is_lost_across_a_holder_kill`: a real holder process, SIGKILLed.
//!
//! The test binary starts itself again as the holder (the `#[ignore]`d `attach_holder_child`,
//! which does nothing unless `NDN_HEAP_ATTACH_KILL_CHILD` names the directory): a real node on a
//! fjall store in that directory, a [`Dispatcher`] over a Unix socket. The parent is the attached
//! app: it puts 2,200 entries one at a time and notes each put that was acknowledged, and a
//! thread SIGKILLs the child through its handle after a random number of them, while the next put
//! is in flight. Then the parent starts a real [`Node`] on the **same store directory**, as the
//! process that takes the holder's place does, promotes its attached node with it, and asserts
//! that every put that was acknowledged is there, read through the old `Heap` handle (now held).
//!
//! **What this proves, and what it does not.** A put that returned is **process-durable**
//! (heap.md §4.1): it is in the store's journal in the operating system's cache, so it survives
//! the death of the process. It is **not power-loss durable** (that is `durable: Some(true)` and
//! a flush, heap.md §4.9): a power cut or a kernel crash may lose a put whose flush had not
//! happened. The kill here is SIGKILL, which is the first kind of loss only.
//!
//! The link is the small [`SocketLink`] below: length-prefixed frames over the socket, a reader
//! thread per end. It needs no memfd: a value over 112 KiB goes as a copy here (the test puts
//! none). The child is the test's own to kill: [`ChildRun`] kills and waits for it in its drop, so
//! no path leaves it alive.

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use parking_lot::Mutex;
use tokio::sync::{mpsc, watch};

use super::auth::Right;
use super::holder_kit::{Rig, peer_of};
use super::limits::{DispatcherLimits, Rate};
use super::link::{
    AttachLink, CloseWhy, ClosedFuture, LinkLost, LostWhy, Peer, Received, RecvFuture, SendFuture,
    TrySend,
};
use super::node::{AttachedConfig, AttachedNode};
use crate::error::HeapError;
use crate::node::tests::{Dev, boot, cfg, public, solo, space};
use crate::space::PutOptions;
use crate::test_kit::{ChildRun, Engine, n};

/// What tells the child it is the child: the directory of its store and of the socket.
const ROLE: &str = "NDN_HEAP_ATTACH_KILL_CHILD";

/// How many puts the parent sends if the holder is never killed.
const PUTS: u64 = 2_200;

/// The most the whole case may take.
const LIMIT: Duration = Duration::from_secs(180);

// -- The link -----------------------------------------------------------------------------------

/// An [`AttachLink`] over a Unix socket: each record is `len:u32 | flag:u8 | record`, and with
/// the flag `blob_len:u32 | blob`. One reader thread per end feeds the inbox.
struct SocketLink {
    peer: Peer,
    stream: UnixStream,
    writer: Mutex<UnixStream>,
    inbox: tokio::sync::Mutex<mpsc::UnboundedReceiver<Received>>,
    lost: Arc<watch::Sender<Option<LinkLost>>>,
}

impl SocketLink {
    fn new(stream: UnixStream, peer: Peer) -> Arc<SocketLink> {
        let (tx, rx) = mpsc::unbounded_channel();
        let lost = Arc::new(watch::Sender::new(None));
        let mut reader = stream.try_clone().expect("the socket clones");
        let reading = Arc::clone(&lost);
        std::thread::spawn(move || {
            let why = loop {
                match read_frame(&mut reader) {
                    Ok(received) => {
                        if tx.send(received).is_err() {
                            break LostWhy::Closed;
                        }
                    }
                    Err(_) => break LostWhy::PeerClosed,
                }
            };
            // The end of the stream: what was read is in the inbox, and then the loss.
            note_loss(&reading, LinkLost { why });
        });
        Arc::new(SocketLink {
            peer,
            writer: Mutex::new(stream.try_clone().expect("the socket clones")),
            stream,
            inbox: tokio::sync::Mutex::new(rx),
            lost,
        })
    }

    fn lost_now(&self) -> Option<LinkLost> {
        self.lost.borrow().clone()
    }

    fn write(&self, record: &[u8], blob: Option<&[u8]>) -> Result<(), LinkLost> {
        if let Some(lost) = self.lost_now() {
            return Err(lost);
        }
        let mut frame = Vec::with_capacity(9 + record.len() + blob.map_or(0, <[u8]>::len));
        frame.extend_from_slice(
            &u32::try_from(record.len())
                .expect("a record fits")
                .to_be_bytes(),
        );
        frame.push(u8::from(blob.is_some()));
        frame.extend_from_slice(record);
        if let Some(blob) = blob {
            frame.extend_from_slice(
                &u32::try_from(blob.len())
                    .expect("a blob fits")
                    .to_be_bytes(),
            );
            frame.extend_from_slice(blob);
        }
        let written = self.writer.lock().write_all(&frame);
        if written.is_err() {
            let lost = LinkLost {
                why: LostWhy::PeerClosed,
            };
            note_loss(&self.lost, lost.clone());
            return Err(lost);
        }
        Ok(())
    }
}

fn note_loss(lost: &watch::Sender<Option<LinkLost>>, loss: LinkLost) {
    lost.send_if_modified(|current| {
        if current.is_some() {
            return false;
        }
        *current = Some(loss);
        true
    });
}

fn read_frame(stream: &mut UnixStream) -> std::io::Result<Received> {
    let mut head = [0u8; 5];
    stream.read_exact(&mut head)?;
    let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
    let mut record = vec![0u8; len];
    stream.read_exact(&mut record)?;
    let blob = if head[4] == 1 {
        let mut size = [0u8; 4];
        stream.read_exact(&mut size)?;
        let mut blob = vec![0u8; u32::from_be_bytes(size) as usize];
        stream.read_exact(&mut blob)?;
        Some(super::test_kit::blob_of(blob))
    } else {
        None
    };
    Ok(Received {
        record: Bytes::from(record),
        blob,
    })
}

impl AttachLink for SocketLink {
    fn peer(&self) -> &Peer {
        &self.peer
    }

    fn send(&self, record: Bytes) -> SendFuture<'_> {
        Box::pin(async move { self.write(&record, None) })
    }

    fn try_send(&self, record: Bytes) -> Result<(), TrySend> {
        self.write(&record, None).map_err(TrySend::Lost)
    }

    fn send_with_blob(&self, record: Bytes, blob: Bytes) -> SendFuture<'_> {
        Box::pin(async move { self.write(&record, Some(&blob)) })
    }

    fn recv(&self) -> RecvFuture<'_> {
        Box::pin(async move {
            let mut inbox = self.inbox.lock().await;
            match inbox.recv().await {
                Some(received) => Ok(received),
                None => Err(self.lost_now().unwrap_or(LinkLost {
                    why: LostWhy::PeerClosed,
                })),
            }
        })
    }

    fn close(&self, why: CloseWhy) {
        note_loss(&self.lost, why.lost());
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }

    fn closed(&self) -> ClosedFuture<'_> {
        Box::pin(async move {
            let mut rx = self.lost.subscribe();
            match rx.wait_for(Option::is_some).await {
                Ok(lost) => lost.clone().expect("waited for a loss"),
                Err(_) => LinkLost {
                    why: LostWhy::Closed,
                },
            }
        })
    }
}

// -- The child: the holder ----------------------------------------------------------------------

fn store_dir(dir: &str) -> PathBuf {
    Engine::Fjall.live(std::path::Path::new(dir))
}

async fn kill_dev_on(dir: &str) -> Dev {
    // The same device, the same keys, in both processes (as `node_tests`' kill case).
    let mut dev = solo().await;
    dev.store = Arc::new(ndn_sync::store::BackendStore::open_fjall(store_dir(dir)).unwrap());
    dev
}

/// The holder: a node on a fjall store in the directory the parent names, a dispatcher over the
/// socket there, the app `app` granted write on the space. It runs until it is killed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "the child of the kill case; it runs only when the case starts it"]
async fn attach_holder_child() {
    let Ok(dir) = std::env::var(ROLE) else {
        return;
    };
    let mut dev = solo().await;
    dev.store = Arc::new(ndn_sync::store::BackendStore::open_fjall(store_dir(&dir)).unwrap());
    let (node, _) = boot(&dev, cfg()).await;
    node.create(&space(), public()).await.unwrap();
    let node = Arc::new(node);

    // Nothing in this case is about limits: the puts go as fast as the store takes them.
    let fast = Rate {
        per_second: 1_000_000,
        burst: 1_000_000,
    };
    let limits = DispatcherLimits {
        put_rate: fast,
        put_rate_holder: fast,
        record_rate: fast,
        ..DispatcherLimits::default()
    };
    let rig = Rig::over(node.handle(), Some(Arc::clone(&node)), limits);
    rig.auth.set("app", &[(space(), Right::Write)]);
    let stream = UnixStream::connect(std::path::Path::new(&dir).join("link.sock")).unwrap();
    let link: Arc<dyn AttachLink> = SocketLink::new(stream, peer_of("app"));
    let _ = rig.dispatcher.run(link, None).await;
}

// -- The parent: the app, then the process that takes over --------------------------------------

fn random_below(n: u64) -> u64 {
    let mut buf = [0u8; 8];
    getrandom::getrandom(&mut buf).unwrap();
    u64::from_le_bytes(buf) % n
}

fn accept_within(listener: &UnixListener, limit: Duration) -> UnixStream {
    let started = Instant::now();
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                return stream;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    started.elapsed() < limit,
                    "the child holder did not connect within {limit:?}"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("accept: {e}"),
        }
    }
}

#[test]
fn no_acknowledged_put_is_lost_across_a_holder_kill() {
    let dir = tempfile::tempdir().unwrap();
    let dir_name = dir.path().display().to_string();
    let listener = UnixListener::bind(dir.path().join("link.sock")).unwrap();
    listener.set_nonblocking(true).unwrap();
    let child = ChildRun::start(
        "attach::kill_tests::attach_holder_child",
        ROLE,
        dir_name.clone(),
    );
    // The child is ours to kill, on every path: its drop kills it and waits for it.
    let child = Arc::new(Mutex::new(child));
    let stream = accept_within(&listener, Duration::from_secs(90));

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let _enter = rt.enter();
    let outcome = rt.block_on(tokio::time::timeout(LIMIT, async {
        let link: Arc<dyn AttachLink> = SocketLink::new(stream, peer_of("the-holder"));
        let attached = AttachedNode::new(link, AttachedConfig::new("app"));
        let heap = attached
            .open(&space())
            .await
            .expect("the holder opens the space");

        // SIGKILL after a random number of acknowledged puts, while the next one is in flight.
        let target = 20 + random_below(1_500);
        let acked = Arc::new(AtomicU64::new(0));
        let done = Arc::new(AtomicBool::new(false));
        let killer = {
            let (child, acked, done) = (Arc::clone(&child), Arc::clone(&acked), Arc::clone(&done));
            std::thread::spawn(move || {
                while acked.load(Ordering::Acquire) < target {
                    if done.load(Ordering::Acquire) {
                        return false;
                    }
                    std::thread::yield_now();
                }
                child.lock().kill();
                true
            })
        };

        let mut acknowledged = Vec::new();
        let mut refused = None;
        for k in 1..=PUTS {
            let put = heap
                .put(
                    &n(&format!("/p/{k}")),
                    Bytes::from(format!("v{k}")),
                    PutOptions {
                        durable: Some(false),
                        pieces: false,
                    },
                )
                .await;
            match put {
                Ok(_) => {
                    acknowledged.push(k);
                    acked.store(k, Ordering::Release);
                }
                Err(e) => {
                    refused = Some((k, e));
                    break;
                }
            }
        }
        done.store(true, Ordering::Release);
        let killed = killer.join().unwrap();
        (attached, heap, acknowledged, refused, killed, target)
    }));
    let (attached, heap, acknowledged, refused, killed, target) =
        outcome.expect("the case ends within its limit");
    assert!(killed, "the child was killed by the case, at put {target}");
    let (at, e) = refused.expect("a put after the kill is refused");
    assert!(
        matches!(e, HeapError::NotReady { .. }),
        "a put in flight at the kill, and the ones after it, are NotReady: {e:?}"
    );
    assert!(
        acknowledged.len() as u64 >= target && (acknowledged.len() as u64) < PUTS,
        "the kill came in the middle: {} acknowledged, killed after {target}, refused at {at}",
        acknowledged.len()
    );
    println!(
        "holder SIGKILLed after {target} acknowledged puts; {} were acknowledged, put {at} was in \
         flight and answered: {e}",
        acknowledged.len()
    );

    // The process that takes the holder's place: a node on the same store, over the same
    // keys. The child is dead (killed and waited for), so its store is free.
    let verified = rt.block_on(tokio::time::timeout(LIMIT, async {
        tokio::time::timeout(Duration::from_secs(60), attached.lost())
            .await
            .expect("the link of a killed holder is lost");
        let dev = kill_dev_on(&dir_name).await;
        let (node, _) = boot(&dev, cfg()).await;
        let own = node.space(&space()).expect("the space is held again");
        attached
            .promote(&node)
            .await
            .expect("the process becomes the holder");

        for k in &acknowledged {
            // Through the old handle, now held, and through the node's own.
            for heap in [&heap, &own] {
                let item = heap
                    .kept(&n(&format!("/p/{k}")))
                    .await
                    .unwrap()
                    .unwrap_or_else(|| {
                        panic!("put {k} was acknowledged before the kill and is not in the store")
                    });
                assert_eq!(item.bytes, Bytes::from(format!("v{k}")));
            }
        }
        // And the handle goes on writing, into this node's store.
        heap.put(&n("/after"), Bytes::from("kill"), PutOptions::default())
            .await
            .unwrap();
        assert!(own.kept(&n("/after")).await.unwrap().is_some());
        node.close().await;
    }));
    verified.expect("the verification ends within its limit");
}

//! Lazy values (docs/specs/heap.md §3.5 the band, §8.4–§8.5 what is owed and the `asked` set,
//! §10.3 `PutOptions::pieces`, `kept_entry` and `earlier`).
//!
//! A superseded value is never fetched unless a caller reads it. The cases forge other devices'
//! entries (blobs whose pieces are nowhere) and hand them to the node as a fetch would, then
//! look at what the node owes its pieces ([`SpaceInner::unassembled`]).
//!
//! [`SpaceInner::unassembled`]: crate::space::SpaceInner::unassembled

use std::time::Duration;

use bytes::Bytes;
use futures::FutureExt;

use crate::error::{HeapError, NextStep};
use crate::log::Outcome;
use crate::node::Node;
use crate::node::tests::{Dev, boot, bytes, cfg, deliver, private, public, solo, space, world};
use crate::register::EntryId;
use crate::space::{ASKED_MAX, Heap, PutOne, PutOptions};
use crate::surface_tests::{forge, put_body, take};
use crate::test_kit::n;
use crate::wire::{Body, Entry, EntryRef, Payload, Prev, PutBody, log_name};

/// A node that owns a public space, and one more device of the owner's person that writes
/// into it by forged entries.
struct Bed {
    devs: Vec<Dev>,
    node: Node,
    heap: Heap,
    /// The seq the forging device last used and the digest of its entry.
    last: (u64, Option<[u8; 32]>),
    /// A counter that makes each forged root distinct.
    roots: u32,
}

async fn bed() -> Bed {
    let devs = world(&["/alice/laptop", "/alice/phone"]).await;
    let (node, _) = boot(&devs[0], cfg()).await;
    let heap = node.create(&space(), public()).await.unwrap();
    Bed {
        devs,
        node,
        heap,
        last: (0, None),
        roots: 0,
    }
}

impl Bed {
    /// The forging device's next entry, `body`, superseding `after`, applied.
    async fn forged(&mut self, body: Body, after: &[&EntryId]) -> EntryId {
        let (seq, digest) = self.last;
        let prev = digest.map(|digest| Prev { digest, seq: None });
        let after: Vec<EntryRef> = after.iter().map(|id| (*id).clone()).collect();
        let (id, packet) = forge(&self.devs[1], seq + 1, prev, after, body);
        self.last = (seq + 1, Some(id.digest));
        assert_eq!(take(&self.node, packet).await, Outcome::Applied);
        id
    }

    /// A value in pieces at `path` whose pieces are nowhere, superseding `after`.
    async fn blob(&mut self, path: &str, after: &[&EntryId]) -> EntryId {
        self.roots += 1;
        let mut root = [0u8; 32];
        root[..4].copy_from_slice(&self.roots.to_be_bytes());
        let body = Body::Put(PutBody {
            path: n(path),
            payload: Payload::Blob {
                size: 1 << 20,
                root,
            },
        });
        self.forged(body, after).await
    }

    async fn inline(&mut self, path: &str, value: &str, after: &[&EntryId]) -> EntryId {
        self.forged(put_body(path, value), after).await
    }

    /// The entries the node owes the pieces of now.
    fn owed(&self) -> Vec<EntryId> {
        let held = self.heap.held();
        held.inner.unassembled().into_iter().map(|b| b.id).collect()
    }
}

fn pieces() -> PutOptions {
    PutOptions {
        pieces: true,
        ..PutOptions::default()
    }
}

/// The payload of the entry `id` as this device stored it.
fn payload_of(dev: &Dev, id: &EntryId) -> Payload {
    let wire = dev
        .store
        .get(&log_name(&id.device, &space(), id.seq))
        .expect("the entry is stored");
    let data = ndn_packet::Data::decode(wire).expect("a Data");
    let content = data.content().expect("content");
    match Entry::decode(content).expect("the entry decodes").body {
        Body::Put(put) => put.payload,
        other => panic!("a Put: {other:?}"),
    }
}

// -- The writer's choice -----------------------------------------------------------------------

/// `pieces` writes a value of the band (1,025 to 6,144 octets) in pieces, assembled in the
/// entry's own batch (readable at once, nothing fetched); without it the value is `INLINE`, and
/// a value of 1,024 octets or fewer is `INLINE` whatever is asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_band_value_written_with_pieces_is_a_blob_assembled_locally() {
    let dev = solo().await;
    let (node, _) = boot(&dev, cfg()).await;
    let heap = node.create(&space(), public()).await.unwrap();
    let value = Bytes::from(vec![9u8; 2048]);
    let id = heap.put(&n("/doc"), value.clone(), pieces()).await.unwrap();
    assert!(
        matches!(payload_of(&dev, &id), Payload::Blob { size: 2048, .. }),
        "a 2 KB value with pieces is a BLOB: {:?}",
        payload_of(&dev, &id)
    );
    let marker = crate::store::Kind::ASSEMBLED.of(&log_name(&id.device, &space(), id.seq));
    assert!(
        dev.store.contains(&marker),
        "assembled in the entry's batch"
    );
    let kept = heap.kept(&n("/doc")).now_or_never().expect("no wait");
    assert_eq!(kept.unwrap().unwrap().bytes, value);
    assert!(
        heap.held().inner.unassembled().is_empty(),
        "nothing is owed"
    );

    let id = heap
        .put(&n("/doc"), value.clone(), PutOptions::default())
        .await
        .unwrap();
    assert!(matches!(payload_of(&dev, &id), Payload::Inline(_)));
    let id = heap
        .put(&n("/small"), Bytes::from(vec![1u8; 1024]), pieces())
        .await
        .unwrap();
    assert!(
        matches!(payload_of(&dev, &id), Payload::Inline(_)),
        "1,024 octets or fewer is INLINE whatever is asked"
    );
    let id = heap
        .put(
            &n("/big"),
            Bytes::from(vec![1u8; 6145]),
            PutOptions::default(),
        )
        .await
        .unwrap();
    assert!(matches!(payload_of(&dev, &id), Payload::Blob { .. }));
}

// -- What is owed --------------------------------------------------------------------------------

/// Today's behaviour, kept: a value in pieces that something newer supersedes is not owed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_superseded_blob_is_not_fetched_by_default() {
    let mut b = bed().await;
    let old = b.blob("/p", &[]).await;
    assert_eq!(b.owed(), vec![old.clone()], "the head is owed");
    b.inline("/p", "newer", &[&old]).await;
    assert!(b.owed().is_empty(), "superseded, it is not: {:?}", b.owed());
}

/// `kept_entry` of a superseded value in pieces answers `Unavailable` (retry later) and owes its
/// pieces while the caller keeps asking; when the caller stops, the ask ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kept_entry_fetches_a_superseded_blob_while_asked_and_stops_when_the_caller_does() {
    let mut b = bed().await;
    let old = b.blob("/p", &[]).await;
    b.inline("/p", "newer", &[&old]).await;
    assert!(b.owed().is_empty());

    let refused = b.heap.kept_entry(&old, &n("/p")).await.unwrap_err();
    assert!(
        matches!(refused, HeapError::Unavailable { .. }),
        "{refused:?}"
    );
    assert_eq!(refused.next(), NextStep::RetryLater);
    assert_eq!(b.owed(), vec![old.clone()], "asking owes its pieces");

    // A caller that keeps asking keeps it owed across the gathering's turns.
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let again = b.heap.kept_entry(&old, &n("/p")).await.unwrap_err();
        assert!(matches!(again, HeapError::Unavailable { .. }), "{again:?}");
        assert_eq!(b.owed(), vec![old.clone()], "still asked");
    }
    // It stops: within a turn or two the ask is gone.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while !b.owed().is_empty() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the ask of a caller that stopped asking ended"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The asked set holds at most `ASKED_MAX` values: a newer ask drops the oldest.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_asked_set_is_bounded_and_drops_the_oldest_ask() {
    let mut b = bed().await;
    let mut asked = Vec::new();
    for i in 0..=ASKED_MAX {
        let path = format!("/p{i}");
        let old = b.blob(&path, &[]).await;
        b.inline(&path, "newer", &[&old]).await;
        let refused = b.heap.kept_entry(&old, &n(&path)).await.unwrap_err();
        assert!(
            matches!(refused, HeapError::Unavailable { .. }),
            "{refused:?}"
        );
        asked.push(old);
    }
    let owed = b.owed();
    assert_eq!(owed.len(), ASKED_MAX, "{owed:?}");
    assert!(!owed.contains(&asked[0]), "the oldest ask is dropped");
    assert!(asked[1..].iter().all(|id| owed.contains(id)));
}

// -- Reading history -----------------------------------------------------------------------------

/// An inline value that is no head any more is read from the held entry: at once, no network.
/// `earlier` walks back three versions by the `after` each entry signed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inline_history_is_read_with_no_network_and_earlier_walks_back() {
    let mut b = bed().await;
    let v1 = b.inline("/p", "one", &[]).await;
    let v2 = b.inline("/p", "two", &[&v1]).await;
    let v3 = b.inline("/p", "three", &[&v2]).await;
    let v4 = b.inline("/p", "four", &[&v3]).await;
    let path = n("/p");

    let mut at = v4.clone();
    let mut seen = Vec::new();
    for _ in 0..3 {
        let earlier = b.heap.earlier(&at, &path).now_or_never().expect("no wait");
        let earlier = earlier.unwrap();
        assert_eq!(earlier.len(), 1, "{earlier:?}");
        at = earlier[0].clone();
        let item = b
            .heap
            .kept_entry(&at, &path)
            .now_or_never()
            .expect("no wait");
        let item = item.unwrap();
        assert_eq!(item.id, at);
        assert_eq!(item.path, path);
        assert_eq!(item.writer, n("/alice/phone"));
        seen.push(String::from_utf8(item.bytes.to_vec()).unwrap());
    }
    assert_eq!(seen, ["three", "two", "one"]);
    assert_eq!(at, v1);
    assert!(b.heap.earlier(&v1, &path).await.unwrap().is_empty());
    assert!(b.owed().is_empty(), "reading inline history owes nothing");

    // A removal reads as an empty value.
    let gone = b.inline("/p", "", &[&v4]).await;
    assert!(
        b.heap
            .kept_entry(&gone, &path)
            .await
            .unwrap()
            .bytes
            .is_empty()
    );

    // An entry that writes nothing at the path is a request to fix; an id not applied here is
    // not ready.
    let wrong = b.heap.kept_entry(&v2, &n("/q")).await.unwrap_err();
    assert!(matches!(wrong, HeapError::BadRequest { .. }), "{wrong:?}");
    assert_eq!(wrong.next(), NextStep::FixRequest);
    let wrong = b.heap.earlier(&v2, &n("/q")).await.unwrap_err();
    assert!(matches!(wrong, HeapError::BadRequest { .. }), "{wrong:?}");
    let unknown = EntryRef {
        seq: 99,
        ..v2.clone()
    };
    let not = b.heap.kept_entry(&unknown, &path).await.unwrap_err();
    assert!(matches!(not, HeapError::NotReady { .. }), "{not:?}");
    let not = b.heap.earlier(&unknown, &path).await.unwrap_err();
    assert!(matches!(not, HeapError::NotReady { .. }), "{not:?}");
}

/// For a Puts entry `earlier` and `kept_entry` take the put at the given path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn earlier_of_a_puts_entry_is_the_put_at_the_given_path() {
    let dev = solo().await;
    let (node, _) = boot(&dev, cfg()).await;
    let heap = node.create(&space(), public()).await.unwrap();
    let x1 = heap
        .put(&n("/x"), bytes("x one"), PutOptions::default())
        .await
        .unwrap();
    let both = heap
        .put_many(&[
            PutOne {
                path: n("/x"),
                bytes: bytes("x two"),
                merged: None,
            },
            PutOne {
                path: n("/y"),
                bytes: bytes("y one"),
                merged: None,
            },
        ])
        .await
        .unwrap();
    assert_eq!(
        heap.earlier(&both, &n("/x")).await.unwrap(),
        vec![x1.clone()]
    );
    assert!(heap.earlier(&both, &n("/y")).await.unwrap().is_empty());
    assert_eq!(
        heap.kept_entry(&both, &n("/y")).await.unwrap().bytes,
        bytes("y one")
    );
    assert_eq!(
        heap.kept_entry(&x1, &n("/x")).await.unwrap().bytes,
        bytes("x one")
    );
}

/// A person outside a sealed space's audience reads no history: `Sealed`, as `kept`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sealed_non_reader_gets_sealed() {
    let devs = world(&["/alice/laptop", "/bob/laptop"]).await;
    let (alice, _) = boot(&devs[0], cfg()).await;
    let heap = alice.create(&space(), private(&[])).await.unwrap();
    let id = heap
        .put(&n("/secret"), bytes("not for bob"), PutOptions::default())
        .await
        .unwrap();
    let (bob, _) = boot(&devs[1], cfg()).await;
    let theirs = bob.open(&space()).await.unwrap();
    deliver(&devs[0], &bob).await;
    let kept = theirs.kept(&n("/secret")).await.unwrap_err();
    assert!(matches!(kept, HeapError::Sealed { .. }), "{kept:?}");
    for refused in [
        theirs.kept_entry(&id, &n("/secret")).await.unwrap_err(),
        theirs.earlier(&id, &n("/secret")).await.unwrap_err(),
    ] {
        assert!(matches!(refused, HeapError::Sealed { .. }), "{refused:?}");
        assert_eq!(refused.next(), NextStep::AskOwner);
    }
    // The owner, a reader, reads its own history of the sealed space.
    assert_eq!(
        heap.kept_entry(&id, &n("/secret")).await.unwrap().bytes,
        bytes("not for bob")
    );
    assert!(heap.earlier(&id, &n("/secret")).await.unwrap().is_empty());
}

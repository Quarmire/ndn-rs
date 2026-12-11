//! The equivalence suite (`SHAPES-ATTACH.md` §9, A3): each case is **one body written against
//! `Heap`**, run twice by [`both!`]: on a held heap (a node of its own) and on an attached one
//! (an `AttachedNode` over the loopback link to a real `Dispatcher` over a real node, fake
//! `AttachAuth` and `HolderSpaces` from `holder_kit`). A body asserts what a caller sees: the
//! same results and the same errors. What an attached heap learns from the holder arrives over
//! the link, so a body that reads what it just caused first calls [`Fx::settle`].
//!
//! The bodies restate the cases of `chan/get_tests.rs` (the kept part and `ask`'s refusal),
//! `space_tests.rs` (put, kept, put_merged, kept_all, change, members) and `query/serve_tests.rs`
//! (serve's registration and refusals) that a caller of `Heap` can see: the originals stay and
//! keep running on held nodes. **Skipped, with the reason:** the emission cases that need a
//! receiver of another process (an attached heap delivers its own emissions only: R9's reading
//! half is not built), the cases that read
//! a node's internals (`heap.held().inner...`: overflow counters, withdrawal through the log,
//! sealed epochs), and the cases that need a second device (the trust, grant and revocation
//! cases): they are about the holder's node, which an attached heap does not have.

use std::collections::BTreeMap;
use std::time::Duration;

use bytes::Bytes;
use futures::FutureExt;
use ndn_foundation_types::Name;

use super::auth::Right;
use super::holder_kit::Bed;
use super::limits::{DelegateLimits, DispatcherLimits};
use super::node_kit::link_node_with;
use crate::chan::items::Items;
use crate::chan::verbs::{GetOptions, Got, Kind, Live, Select};
use crate::error::HeapError;
use crate::node::tests::{boot, cfg, public, solo, space};
use crate::query::{Query, Reply, ServeError};
use crate::register::EntryId;
use crate::space::{Forget, Heap, MembersChange, PUTS_MAX, PutOne, PutOptions};
use crate::test_kit::n;

/// What a body runs against: the heap under test, a heap that writes the same space where the
/// space lives (for what "another writer" does), and how to wait for the link.
struct Fx {
    heap: Heap,
    writer: Heap,
    attached: bool,
    _keep: Box<dyn std::any::Any + Send>,
}

impl Fx {
    /// Wait for what was caused to have reached this heap: nothing on a held heap, the link's
    /// round trips on an attached one.
    async fn settle(&self) {
        if self.attached {
            tokio::time::sleep(Duration::from_millis(250)).await;
        } else {
            tokio::task::yield_now().await;
        }
    }
}

/// A held heap whose kept feeds queue `queue` changes.
async fn held(queue: usize) -> Fx {
    let dev = solo().await;
    let mut config = cfg();
    config.watch_queue = queue;
    let (node, _) = boot(&dev, config).await;
    let heap = node.create(&space(), public()).await.unwrap();
    Fx {
        writer: heap.clone(),
        heap,
        attached: false,
        _keep: Box::new((dev, node)),
    }
}

/// An attached heap (the app owns the space) whose kept feeds queue `queue` changes.
async fn attached(queue: usize) -> Fx {
    // A holder that serves channels: a held `get` takes emissions, so the attached one is given
    // a holder that answers its `READ_OPEN` (a holder that does not tells the `get` so).
    let bed = Bed::with(DispatcherLimits {
        delegate: Some(DelegateLimits::default()),
        ..DispatcherLimits::default()
    })
    .await;
    bed.rig.auth.set("app", &[(space(), Right::Own)]);
    let linked = link_node_with(&bed.rig, "app", |config| config.watch_queue = queue);
    let heap = linked
        .node
        .open(&space())
        .await
        .expect("the grant names it");
    Fx {
        writer: bed.heap.clone(),
        heap,
        attached: true,
        _keep: Box::new((bed, linked)),
    }
}

macro_rules! both {
    ($name:ident, $queue:expr) => {
        mod $name {
            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn held() {
                super::$name(super::held($queue).await).await
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn attached() {
                super::$name(super::attached($queue).await).await
            }
        }
    };
}

// -- What the bodies read with -------------------------------------------------------------------

fn everything() -> Select {
    Select::Prefix(Name::root())
}

type Seen = (String, String, &'static str);

fn seen(got: &Got) -> Seen {
    let kind = match &got.kind {
        Kind::Kept(kept) if kept.removed => "removed",
        Kind::Kept(_) => "kept",
        Kind::Emitted(_) => "emitted",
        Kind::Answered(_) => "answered",
    };
    (
        got.path.to_string(),
        String::from_utf8_lossy(&got.bytes).into_owned(),
        kind,
    )
}

fn item(path: &str, value: &str, kind: &'static str) -> Seen {
    (path.to_owned(), value.to_owned(), kind)
}

/// Everything the stream holds now, without waiting; a notice fails the body (none is expected).
fn drain(items: &mut Items) -> Vec<Seen> {
    let mut out = Vec::new();
    while let Some(Some(next)) = items.next().now_or_never() {
        match next {
            Ok(got) => out.push(seen(&got)),
            Err(notice) => panic!("no notice is expected here: {notice:?}"),
        }
    }
    out
}

/// What the stream tells until it has been quiet for two settles.
async fn collect(fx: &Fx, items: &mut Items) -> Vec<Seen> {
    let mut all = Vec::new();
    let mut quiet = 0;
    while quiet < 2 {
        fx.settle().await;
        let more = drain(items);
        quiet = if more.is_empty() { quiet + 1 } else { 0 };
        all.extend(more);
    }
    all
}

async fn keep(heap: &Heap, path: &str, value: &str) -> EntryId {
    heap.put(
        &n(path),
        Bytes::copy_from_slice(value.as_bytes()),
        PutOptions::default(),
    )
    .await
    .unwrap_or_else(|e| panic!("a writer keeps a value: {e:?}"))
}

fn kept_only() -> GetOptions {
    GetOptions {
        live: Live::Off,
        ..GetOptions::default()
    }
}

/// The value of each path as a reader that applied `told` in order holds it.
fn fold(told: &[Seen]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (path, value, kind) in told {
        if *kind == "removed" {
            map.remove(path);
        } else {
            map.insert(path.clone(), value.clone());
        }
    }
    map
}

// -- space_tests: put, kept, put_merged, kept_all, change, members ---------------------------------

async fn put_kept_remove_round_trip(fx: Fx) {
    let heap = &fx.heap;
    assert_eq!(heap.name(), &space());
    let one = keep(heap, "/a", "one").await;
    let kept = heap.kept(&n("/a")).await.unwrap().expect("a value");
    assert_eq!((kept.bytes.as_ref(), &kept.id), (&b"one"[..], &one));
    assert!(heap.applied(&one));
    assert_eq!(heap.kept(&n("/missing")).await.unwrap(), None);
    let gone = keep(heap, "/a", "").await;
    assert_ne!(gone, one);
    assert_eq!(
        heap.kept(&n("/a")).await.unwrap(),
        None,
        "a removal is empty bytes"
    );
}

both!(put_kept_remove_round_trip, 4096);

async fn kept_all_gives_the_winner_first_and_put_merged_joins_heads(fx: Fx) {
    let heap = &fx.heap;
    let first = keep(heap, "/m", "v1").await;
    assert_eq!(heap.kept_all(&n("/m")).await.unwrap().len(), 1);
    let merged = heap
        .put_merged(
            &n("/m"),
            Bytes::from_static(b"merged"),
            std::slice::from_ref(&first),
            PutOptions::default(),
        )
        .await
        .unwrap();
    assert!(merged.open.is_empty(), "a single head is left");
    let all = heap.kept_all(&n("/m")).await.unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(
        (all[0].bytes.as_ref(), &all[0].id),
        (&b"merged"[..], &merged.id)
    );
    // An id that names no applied entry is refused the same way.
    let unknown = EntryId {
        device: n("/nobody"),
        seq: 99,
        digest: [3; 32],
    };
    let err = heap
        .put_merged(
            &n("/m"),
            Bytes::from_static(b"x"),
            &[unknown],
            PutOptions::default(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, HeapError::NotReady { .. }), "{err:?}");
    // More than eight heads is the caller's mistake.
    let ids: Vec<EntryId> = (0..9)
        .map(|seq| EntryId {
            device: n("/d"),
            seq,
            digest: [seq as u8; 32],
        })
        .collect();
    let err = heap
        .put_merged(
            &n("/m"),
            Bytes::from_static(b"x"),
            &ids,
            PutOptions::default(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, HeapError::BadRequest { .. }), "{err:?}");
}

both!(
    kept_all_gives_the_winner_first_and_put_merged_joins_heads,
    4096
);

fn one(path: &str, value: &[u8], merged: Option<Vec<EntryId>>) -> PutOne {
    PutOne {
        path: n(path),
        bytes: Bytes::copy_from_slice(value),
        merged,
    }
}

async fn put_many_writes_every_path_as_one_entry_and_refuses_what_does_not_fit(fx: Fx) {
    let heap = &fx.heap;
    let first = keep(heap, "/p/a", "old").await;
    let mut items = heap.get(everything(), kept_only()).unwrap();
    fx.settle().await;
    assert_eq!(drain(&mut items), vec![item("/p/a", "old", "kept")]);
    let id = heap
        .put_many(&[
            one("/p/a", b"new", Some(vec![first.clone()])),
            one("/p/b", b"bee", None),
            one("/p/c", b"", None),
        ])
        .await
        .unwrap();
    for (path, value) in [("/p/a", &b"new"[..]), ("/p/b", b"bee")] {
        let kept = heap.kept(&n(path)).await.unwrap().expect("a value");
        assert_eq!((kept.bytes.as_ref(), &kept.id), (value, &id), "{path}");
    }
    assert_eq!(
        heap.kept(&n("/p/c")).await.unwrap(),
        None,
        "an empty put removes"
    );
    assert_eq!(
        heap.kept_all(&n("/p/a")).await.unwrap().len(),
        1,
        "it merged the old head"
    );
    assert!(heap.applied(&id));
    assert_eq!(
        collect(&fx, &mut items).await,
        vec![item("/p/a", "new", "kept"), item("/p/b", "bee", "kept")],
        "one entry, its paths told in order"
    );
    // Refused before anything is signed, held or attached alike.
    let refused = |err: HeapError| err;
    let many: Vec<PutOne> = (0..=PUTS_MAX)
        .map(|i| one(&format!("/q/{i}"), b"v", None))
        .collect();
    let err = refused(heap.put_many(&many).await.unwrap_err());
    assert!(
        matches!(err, HeapError::BadRequest { .. }),
        "33 puts: {err:?}"
    );
    let err = refused(heap.put_many(&many[..1]).await.unwrap_err());
    assert!(
        matches!(err, HeapError::BadRequest { .. }),
        "one put: {err:?}"
    );
    let err = refused(
        heap.put_many(&[one("/q", b"1", None), one("/q", b"2", None)])
            .await
            .unwrap_err(),
    );
    assert!(
        matches!(err, HeapError::BadRequest { .. }),
        "a path twice: {err:?}"
    );
    let err = refused(
        heap.put_many(&[one("/q", &[1; 6145], None), one("/r", b"2", None)])
            .await
            .unwrap_err(),
    );
    assert!(
        matches!(err, HeapError::TooLarge { .. }),
        "a value over 6,144: {err:?}"
    );
    let err = refused(
        heap.put_many(&[one("/q", &[1; 6144], None), one("/r", &[2; 6144], None)])
            .await
            .unwrap_err(),
    );
    assert!(
        matches!(err, HeapError::TooLarge { .. }),
        "over one entry: {err:?}"
    );
    assert!(err.to_string().contains("split"), "it says to split: {err}");
    let unknown = EntryId {
        device: n("/nobody"),
        seq: 99,
        digest: [3; 32],
    };
    let err = refused(
        heap.put_many(&[one("/q", b"1", Some(vec![unknown])), one("/r", b"2", None)])
            .await
            .unwrap_err(),
    );
    assert!(
        matches!(err, HeapError::NotReady { .. }),
        "an unknown merge: {err:?}"
    );
    assert_eq!(
        heap.kept(&n("/q")).await.unwrap(),
        None,
        "nothing was written"
    );
}

both!(
    put_many_writes_every_path_as_one_entry_and_refuses_what_does_not_fit,
    4096
);

async fn history_reads_superseded_values_and_walks_back_alike(fx: Fx) {
    let heap = &fx.heap;
    let path = n("/h");
    let v1 = keep(heap, "/h", "one").await;
    let v2 = keep(heap, "/h", "two").await;
    let v3 = keep(heap, "/h", "three").await;
    assert_eq!(heap.earlier(&v3, &path).await.unwrap(), vec![v2.clone()]);
    assert_eq!(heap.earlier(&v2, &path).await.unwrap(), vec![v1.clone()]);
    assert!(heap.earlier(&v1, &path).await.unwrap().is_empty());
    let item = heap.kept_entry(&v1, &path).await.unwrap();
    assert_eq!(
        (item.path, item.bytes, item.id),
        (path.clone(), Bytes::from("one"), v1.clone())
    );

    // A value of the band written in pieces, and one over the link's inline limit, read back
    // once superseded.
    let pieces = PutOptions {
        pieces: true,
        ..PutOptions::default()
    };
    for (at, value) in [("/b", vec![5u8; 2048]), ("/big", vec![6u8; 200 * 1024])] {
        let value = Bytes::from(value);
        let old = heap
            .put(&n(at), value.clone(), pieces.clone())
            .await
            .unwrap();
        keep(heap, at, "newer").await;
        let item = heap.kept_entry(&old, &n(at)).await.unwrap();
        assert_eq!(item.bytes, value, "{at}");
    }

    let err = heap.kept_entry(&v1, &n("/other")).await.unwrap_err();
    assert!(matches!(err, HeapError::BadRequest { .. }), "{err:?}");
    let err = heap.earlier(&v1, &n("/other")).await.unwrap_err();
    assert!(matches!(err, HeapError::BadRequest { .. }), "{err:?}");
    let unknown = EntryId {
        seq: 999,
        ..v1.clone()
    };
    let err = heap.kept_entry(&unknown, &path).await.unwrap_err();
    assert!(matches!(err, HeapError::NotReady { .. }), "{err:?}");
    let err = heap.earlier(&unknown, &path).await.unwrap_err();
    assert!(matches!(err, HeapError::NotReady { .. }), "{err:?}");
    let deep = n("/a/b/c/d/e/f/g/h/i");
    let err = heap.kept_entry(&v1, &deep).await.unwrap_err();
    assert!(matches!(err, HeapError::BadName { .. }), "{err:?}");
    let err = heap.earlier(&v1, &deep).await.unwrap_err();
    assert!(matches!(err, HeapError::BadName { .. }), "{err:?}");
}

both!(history_reads_superseded_values_and_walks_back_alike, 4096);

/// `forget` (spec §8.8): the same answers held and attached, the forgotten value unreadable on
/// both, a head refused as a current value, the bounds refused before anything is sent.
async fn forgetting_pieces_answers_alike(fx: Fx) {
    let heap = &fx.heap;
    let pieces = PutOptions {
        pieces: true,
        ..PutOptions::default()
    };
    let value = Bytes::from(vec![5u8; 2048]);
    let old = heap.put(&n("/f"), value.clone(), pieces).await.unwrap();
    let head = keep(heap, "/f", "newer").await;
    assert_eq!(heap.kept_entry(&old, &n("/f")).await.unwrap().bytes, value);

    let err = heap
        .forget(Forget::Entries(vec![head.clone()]), true)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, HeapError::BadRequest { why } if why.contains("this is a current value")),
        "{err:?}"
    );
    let err = heap
        .forget(Forget::Entries(Vec::new()), true)
        .await
        .unwrap_err();
    assert!(matches!(err, HeapError::BadRequest { .. }), "{err:?}");
    let err = heap
        .forget(
            Forget::Below {
                path_prefix: n("/a/b/c/d/e/f/g/h/i"),
                keep_last: 0,
            },
            true,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, HeapError::BadName { .. }), "{err:?}");

    let gone = heap
        .forget(Forget::Entries(vec![old.clone()]), true)
        .await
        .unwrap();
    assert_eq!(gone.entries, vec![old.clone()]);
    assert!(gone.pieces > 0);
    assert!(
        gone.last_copy_risk,
        "the holder's own value, no holder named"
    );
    let err = heap.kept_entry(&old, &n("/f")).await.unwrap_err();
    assert!(matches!(err, HeapError::Unavailable { .. }), "{err:?}");
    let none = heap
        .forget(
            Forget::Below {
                path_prefix: Name::root(),
                keep_last: 0,
            },
            true,
        )
        .await
        .unwrap();
    assert!(none.entries.is_empty(), "{none:?}");
}

both!(forgetting_pieces_answers_alike, 4096);

async fn members_list_the_owner_first_and_a_change_shows_at_once(fx: Fx) {
    let heap = &fx.heap;
    let members = heap.members();
    assert_eq!(members.owner, n("/alice"));
    assert_eq!(members.writers.first(), Some(&n("/alice")));
    assert!(heap.members_known() && heap.ready());
    heap.change(MembersChange {
        add_writers: vec![n("/bob")],
        ..MembersChange::default()
    })
    .await
    .unwrap();
    assert!(heap.members().writers.contains(&n("/bob")));
    heap.change(MembersChange {
        remove: vec![n("/bob")],
        ..MembersChange::default()
    })
    .await
    .unwrap();
    assert!(!heap.members().writers.contains(&n("/bob")));
    assert!(heap.owner_device().is_ok());
}

both!(
    members_list_the_owner_first_and_a_change_shows_at_once,
    4096
);

async fn a_value_over_the_inline_limit_round_trips_and_a_bad_path_is_refused_by_name(fx: Fx) {
    let heap = &fx.heap;
    let big = Bytes::from(vec![9u8; 200 * 1024]);
    let id = heap
        .put(&n("/big"), big.clone(), PutOptions::default())
        .await
        .unwrap();
    let kept = heap.kept(&n("/big")).await.unwrap().expect("the value");
    assert_eq!((kept.bytes, kept.id), (big, id));
    let deep = n("/a/b/c/d/e/f/g/h/i");
    let err = heap
        .put(&deep, Bytes::from_static(b"x"), PutOptions::default())
        .await
        .unwrap_err();
    assert!(
        matches!(err, HeapError::BadName { ref name, .. } if name == &deep),
        "{err:?}"
    );
    assert_eq!(
        heap.kept(&deep).await.unwrap(),
        None,
        "no value can be there"
    );
}

both!(
    a_value_over_the_inline_limit_round_trips_and_a_bad_path_is_refused_by_name,
    4096
);

async fn a_put_never_waits_on_the_network_and_a_writer_reads_its_own_write(fx: Fx) {
    let started = std::time::Instant::now();
    for i in 0..20 {
        keep(&fx.heap, &format!("/n/{i}"), "v").await;
    }
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(fx.heap.kept(&n("/n/19")).await.unwrap().is_some());
}

both!(
    a_put_never_waits_on_the_network_and_a_writer_reads_its_own_write,
    4096
);

// -- get_tests: the kept part ---------------------------------------------------------------------

async fn get_lists_the_current_values_in_path_order_and_caught_up_resolves(fx: Fx) {
    keep(&fx.heap, "/a", "old").await;
    keep(&fx.heap, "/b", "two").await;
    keep(&fx.heap, "/a", "one").await;
    let mut items = fx.heap.get(everything(), GetOptions::default()).unwrap();
    tokio::time::timeout(Duration::from_secs(20), items.caught_up())
        .await
        .expect("caught_up resolves once the listing was read");
    assert_eq!(
        drain(&mut items),
        vec![item("/a", "one", "kept"), item("/b", "two", "kept")],
        "the current value of each path, in path order, the superseded one never"
    );
    fx.settle().await;
    assert!(drain(&mut items).is_empty(), "and nothing is repeated");

    // Asked for before the listing was read, it resolves too, and the listing still comes first.
    let mut early = fx.heap.get(everything(), kept_only()).unwrap();
    tokio::time::timeout(Duration::from_secs(20), early.caught_up())
        .await
        .expect("caught_up resolves without the listing having been read");
    assert_eq!(
        drain(&mut early),
        vec![item("/a", "one", "kept"), item("/b", "two", "kept")]
    );
}

both!(
    get_lists_the_current_values_in_path_order_and_caught_up_resolves,
    4096
);

async fn a_path_select_and_a_prefix_filter_the_listing_and_the_changes(fx: Fx) {
    for (path, value) in [("/p/a", "1"), ("/p/b/c", "2"), ("/q", "3")] {
        keep(&fx.heap, path, value).await;
    }
    let mut one = fx.heap.get(Select::Path(n("/p/a")), kept_only()).unwrap();
    let mut below = fx.heap.get(Select::Prefix(n("/p")), kept_only()).unwrap();
    fx.settle().await;
    assert_eq!(drain(&mut one), vec![item("/p/a", "1", "kept")]);
    assert_eq!(
        drain(&mut below),
        vec![item("/p/a", "1", "kept"), item("/p/b/c", "2", "kept")]
    );
    keep(&fx.heap, "/q", "4").await;
    keep(&fx.heap, "/p/b/c", "5").await;
    fx.settle().await;
    assert!(drain(&mut one).is_empty());
    assert_eq!(drain(&mut below), vec![item("/p/b/c", "5", "kept")]);
}

both!(
    a_path_select_and_a_prefix_filter_the_listing_and_the_changes,
    4096
);

async fn kept_changes_follow_the_listing_in_apply_order_and_a_removal_is_told(fx: Fx) {
    keep(&fx.heap, "/a", "1").await;
    keep(&fx.heap, "/keep", "k").await;
    let mut items = fx.heap.get(everything(), kept_only()).unwrap();
    fx.settle().await;
    assert_eq!(
        drain(&mut items),
        vec![item("/a", "1", "kept"), item("/keep", "k", "kept")]
    );
    keep(&fx.heap, "/a", "2").await;
    keep(&fx.heap, "/b", "x").await;
    keep(&fx.heap, "/a", "3").await;
    keep(&fx.heap, "/a", "").await;
    fx.settle().await;
    assert_eq!(
        drain(&mut items),
        vec![
            item("/a", "2", "kept"),
            item("/b", "x", "kept"),
            item("/a", "3", "kept"),
            item("/a", "", "removed"),
        ]
    );
}

both!(
    kept_changes_follow_the_listing_in_apply_order_and_a_removal_is_told,
    4096
);

async fn a_slow_reader_loses_no_path_and_a_removal_the_queue_dropped_is_still_told(fx: Fx) {
    keep(&fx.heap, "/gone", "here").await;
    let mut items = fx.heap.get(everything(), kept_only()).unwrap();
    fx.settle().await;
    assert_eq!(drain(&mut items), vec![item("/gone", "here", "kept")]);

    keep(&fx.heap, "/x", "1").await;
    for i in 0..6 {
        keep(&fx.heap, &format!("/s/{i}"), &format!("v{i}")).await;
    }
    keep(&fx.heap, "/x", "2").await;
    keep(&fx.heap, "/x", "3").await;
    keep(&fx.heap, "/gone", "").await;

    // The queue of 4 overflowed. Whatever the heap does about it, no notice, no loss, the
    // latest value of each path, and the removal.
    let told = collect(&fx, &mut items).await;
    let mut want = BTreeMap::new();
    want.insert("/x".to_owned(), "3".to_owned());
    for i in 0..6 {
        want.insert(format!("/s/{i}"), format!("v{i}"));
    }
    assert_eq!(fold(&told), want, "{told:?}");
    let x: Vec<&str> = told
        .iter()
        .filter(|(p, ..)| p == "/x")
        .map(|(_, v, _)| v.as_str())
        .collect();
    assert!(
        x.windows(2).all(|w| w[0] <= w[1]),
        "/x never goes back to an older value: {x:?}"
    );
    assert!(told.contains(&item("/gone", "", "removed")), "{told:?}");

    // And the stream goes on as it was.
    keep(&fx.heap, "/after", "ok").await;
    fx.settle().await;
    assert_eq!(drain(&mut items), vec![item("/after", "ok", "kept")]);
}

both!(
    a_slow_reader_loses_no_path_and_a_removal_the_queue_dropped_is_still_told,
    4
);

async fn another_writers_changes_reach_the_reader_and_asking_for_nothing_is_refused(fx: Fx) {
    let mut items = fx.heap.get(everything(), kept_only()).unwrap();
    keep(&fx.writer, "/w", "from the writer").await;
    fx.settle().await;
    assert_eq!(
        drain(&mut items),
        vec![item("/w", "from the writer", "kept")]
    );

    let err = fx
        .heap
        .get(
            everything(),
            GetOptions {
                kept: false,
                live: Live::Off,
                ..GetOptions::default()
            },
        )
        .unwrap_err();
    assert!(matches!(err, HeapError::BadRequest { .. }), "{err:?}");
    // Kept values alone are a stream; a notice never comes unasked.
    let mut again = fx.heap.get(everything(), kept_only()).unwrap();
    fx.settle().await;
    assert_eq!(drain(&mut again).len(), 1);
}

both!(
    another_writers_changes_reach_the_reader_and_asking_for_nothing_is_refused,
    4096
);

/// An emissions-only `get`: a held heap is caught up at once and waits for emissions, and so is
/// an attached one (its emissions are the app's own, at its channel-only node's local feed, and
/// what the holder reads for it).
async fn an_emissions_only_get_is_caught_up_at_once(fx: Fx) {
    let mut live = fx
        .heap
        .get(
            everything(),
            GetOptions {
                kept: false,
                ..GetOptions::default()
            },
        )
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), live.caught_up())
        .await
        .expect("an emissions-only stream is caught up at once");
}

mod an_emissions_only_get_is_caught_up_at_once_cases {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn held() {
        an_emissions_only_get_is_caught_up_at_once(super::held(4096).await).await
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn attached() {
        an_emissions_only_get_is_caught_up_at_once(super::attached(4096).await).await
    }
}

// -- query/serve_tests: serve's registration and refusals -------------------------------------------

async fn serve_registers_refuses_an_overlap_and_a_long_prefix_and_frees_on_drop(fx: Fx) {
    let heap = &fx.heap;
    let handler = |_q: Query| async { Reply::Pass };
    let first = heap
        .serve(n("/game"), handler)
        .await
        .expect("a writer serves");
    assert_eq!(first.prefix(), &n("/game"));
    let err = heap.serve(n("/game"), handler).await.unwrap_err();
    assert_eq!(
        err,
        ServeError::Overlap {
            existing: n("/game")
        }
    );
    // Nested prefixes are allowed.
    let _nested = heap.serve(n("/game/deep"), handler).await.expect("nested");
    let long = n(&format!("/{}", "x".repeat(256)));
    let err = heap.serve(long, handler).await.unwrap_err();
    assert_eq!(
        err,
        ServeError::BadPrefix {
            size: 256,
            max: 255
        }
    );
    drop(first);
    let mut freed = false;
    for _ in 0..200 {
        if heap.serve(n("/game"), handler).await.is_ok() {
            freed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(freed, "dropping a Serving frees its prefix");
}

both!(
    serve_registers_refuses_an_overlap_and_a_long_prefix_and_frees_on_drop,
    4096
);

//! Forgetting pieces (docs/specs/heap.md invariant 7, §4.3 `forgotten/`, §8.8, §10.3 `forget`).
//!
//! A node may drop the pieces of a value that is the value of no head it holds, never an entry
//! or its marker. The cases write values in pieces on one node, supersede them, forget them and
//! look at the store, at what the node serves and at what it owes; the network half (a peer
//! refills a value owed again) is `mesh_forget_tests`.

use bytes::Bytes;
use ndn_sync::StoreOp;

use crate::error::{HeapError, NextStep, Refusal};
use crate::log::{Blob, Outcome};
use crate::node::Node;
use crate::node::tests::{Dev, boot, cfg, private, public, space, world};
use crate::pieces::{Assembler, PieceError};
use crate::register::EntryId;
use crate::space::{FORGET_MAX, FORGET_VISIT_MAX, Forget, Heap, PutOptions};
use crate::store::Kind;
use crate::surface_tests::{forge, put_body, take};
use crate::test_kit::n;
use crate::wire::{ChunksBody, PieceKind, log_name, parse_piece_name, piece_name};

fn pieces() -> PutOptions {
    PutOptions {
        pieces: true,
        ..PutOptions::default()
    }
}

/// A value of the band, distinct per `k`, that `pieces()` writes in pieces.
fn value(k: u8) -> Bytes {
    Bytes::from((0..2048u32).map(|i| (i as u8) ^ k).collect::<Vec<u8>>())
}

fn entry_name(id: &EntryId) -> ndn_foundation_types::Name {
    log_name(&id.device, &space(), id.seq)
}

/// The pieces of `id`'s value the store holds.
fn held_pieces(dev: &Dev, id: &EntryId) -> usize {
    let entry = entry_name(id);
    dev.store
        .scan_under(&entry, 0)
        .into_iter()
        .filter(|(name, _)| parse_piece_name(name).is_some_and(|p| p.entry == entry))
        .count()
}

fn forgotten_marker(dev: &Dev, id: &EntryId) -> bool {
    dev.store.contains(&Kind::FORGOTTEN.of(&entry_name(id)))
}

fn whole_marker(dev: &Dev, id: &EntryId) -> bool {
    dev.store.contains(&Kind::ASSEMBLED.of(&entry_name(id)))
}

/// The entries the node owes the pieces of now.
fn owed(heap: &Heap) -> Vec<EntryId> {
    heap.held()
        .inner
        .unassembled()
        .into_iter()
        .map(|b| b.id)
        .collect()
}

/// The value in pieces `id` wrote at `path`, as its held entry declares it.
fn blob_of(heap: &Heap, id: &EntryId, path: &str) -> Blob {
    let held = heap.held();
    let log = held.inner.log.lock();
    match log.write_at(id, &n(path)).expect("held").value {
        Err(blob) => blob,
        Ok(_) => panic!("an inline value"),
    }
}

/// Withdraw `id` here as a refusal would, and route what it changes.
fn withdraw(node: &Node, heap: &Heap, id: &EntryId) {
    let held = heap.held();
    let routed = {
        let mut log = held.inner.log.lock();
        let fx = log.withdraw(&id.device, id.seq, Refusal::NotMember);
        held.inner.route(&node.inner, &log, fx, false)
    };
    held.inner.finish(&node.inner, routed);
}

/// A node owning a public space, the laptop of `/alice` (the phone is the second device).
async fn alone() -> (Vec<Dev>, Node, Heap) {
    let devs = world(&["/alice/laptop", "/alice/phone"]).await;
    let (node, _) = boot(&devs[0], cfg()).await;
    let heap = node.create(&space(), public()).await.unwrap();
    (devs, node, heap)
}

/// `v1` in pieces at `/doc`, then `v2` inline over it: `v1` is superseded and whole here.
async fn superseded(heap: &Heap) -> (EntryId, EntryId) {
    let v1 = heap.put(&n("/doc"), value(1), pieces()).await.unwrap();
    let v2 = heap
        .put(
            &n("/doc"),
            Bytes::from_static(b"two"),
            PutOptions::default(),
        )
        .await
        .unwrap();
    (v1, v2)
}

// -- What may be forgotten -----------------------------------------------------------------------

/// A head's value is never forgotten: `BadRequest` saying it is a current value, nothing
/// removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forgetting_a_head_is_refused_as_a_current_value() {
    let (devs, _node, heap) = alone().await;
    let head = heap.put(&n("/head"), value(1), pieces()).await.unwrap();
    let before = held_pieces(&devs[0], &head);
    assert!(before > 0);
    let refused = heap
        .forget(Forget::Entries(vec![head.clone()]), true)
        .await
        .unwrap_err();
    assert!(
        matches!(&refused, HeapError::BadRequest { why } if why.contains("this is a current value")),
        "{refused:?}"
    );
    assert_eq!(refused.next(), NextStep::FixRequest);
    assert_eq!(held_pieces(&devs[0], &head), before, "nothing removed");
    assert!(whole_marker(&devs[0], &head) && !forgotten_marker(&devs[0], &head));

    // All or none: a head among superseded values refuses the call whole.
    let (v1, _) = superseded(&heap).await;
    let refused = heap
        .forget(Forget::Entries(vec![v1.clone(), head.clone()]), true)
        .await;
    assert!(refused.is_err(), "{refused:?}");
    assert!(held_pieces(&devs[0], &v1) > 0, "nothing removed");
}

/// An inline value, a Members entry, no ids and too many ids are refused as bad requests.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_values_in_pieces_are_forgotten_and_the_call_is_bounded() {
    let (_devs, _node, heap) = alone().await;
    let (_, v2) = superseded(&heap).await;
    heap.put(
        &n("/doc"),
        Bytes::from_static(b"three"),
        PutOptions::default(),
    )
    .await
    .unwrap();
    let inline = heap.forget(Forget::Entries(vec![v2.clone()]), true).await;
    assert!(
        matches!(&inline, Err(HeapError::BadRequest { .. })),
        "{inline:?}"
    );
    let members = heap
        .change(crate::space::MembersChange {
            add_writers: vec![n("/bob")],
            ..crate::space::MembersChange::default()
        })
        .await
        .unwrap();
    let members = heap.forget(Forget::Entries(vec![members]), true).await;
    assert!(
        matches!(&members, Err(HeapError::BadRequest { .. })),
        "{members:?}"
    );
    let none = heap.forget(Forget::Entries(Vec::new()), true).await;
    assert!(
        matches!(&none, Err(HeapError::BadRequest { .. })),
        "{none:?}"
    );
    let many = heap
        .forget(Forget::Entries(vec![v2.clone(); FORGET_MAX + 1]), true)
        .await;
    assert!(
        matches!(&many, Err(HeapError::BadRequest { .. })),
        "{many:?}"
    );
    let unknown = EntryId {
        seq: 999,
        ..v2.clone()
    };
    let unknown = heap.forget(Forget::Entries(vec![unknown]), true).await;
    assert!(
        matches!(&unknown, Err(HeapError::NotReady { .. })),
        "{unknown:?}"
    );
}

// -- What forgetting does ------------------------------------------------------------------------

/// A superseded value's pieces and its `assembled/` record go in one forget; the entry, its
/// marker and the history walk stay; a read of it is `Unavailable`, never another value.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forgotten_blob_drops_its_pieces_and_keeps_its_entry_and_marker() {
    let (devs, _node, heap) = alone().await;
    let (v1, v2) = superseded(&heap).await;
    let dev = &devs[0];
    let had = held_pieces(dev, &v1);
    assert!(had > 0 && whole_marker(dev, &v1));

    let gone = heap
        .forget(Forget::Entries(vec![v1.clone()]), true)
        .await
        .unwrap();
    assert_eq!(gone.entries, vec![v1.clone()]);
    assert_eq!(gone.pieces, had as u64);
    assert_eq!(held_pieces(dev, &v1), 0, "every piece is gone");
    assert!(!whole_marker(dev, &v1), "assembled/ is gone");
    assert!(forgotten_marker(dev, &v1), "forgotten/ is written");
    assert!(dev.store.contains(&entry_name(&v1)), "the entry stays");
    assert!(
        dev.store.contains(&Kind::VERIFIED.of(&entry_name(&v1))),
        "its marker stays"
    );
    assert!(heap.applied(&v1), "it is still applied");
    assert_eq!(
        heap.earlier(&v2, &n("/doc")).await.unwrap(),
        vec![v1.clone()],
        "the walk back is unchanged"
    );
    let read = heap.kept_entry(&v1, &n("/doc")).await.unwrap_err();
    assert!(matches!(read, HeapError::Unavailable { .. }), "{read:?}");
    assert_eq!(
        heap.kept(&n("/doc")).await.unwrap().unwrap().bytes,
        Bytes::from_static(b"two"),
        "the head reads as before"
    );

    // Again: no change, nothing removed.
    let again = heap
        .forget(Forget::Entries(vec![v1.clone()]), true)
        .await
        .unwrap();
    assert_eq!((again.entries, again.pieces), (vec![v1.clone()], 0));
}

/// `forgotten/` is durable: after a restart the value is still not whole, not owed, and the
/// record stands.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forgotten_survives_a_restart() {
    let (devs, node, heap) = alone().await;
    let (v1, _) = superseded(&heap).await;
    heap.forget(Forget::Entries(vec![v1.clone()]), true)
        .await
        .unwrap();
    node.flush().await.unwrap();
    drop(heap);
    node.close().await;

    let (node, _) = boot(&devs[0], cfg()).await;
    let heap = node.open(&space()).await.unwrap();
    assert!(forgotten_marker(&devs[0], &v1));
    assert_eq!(held_pieces(&devs[0], &v1), 0);
    assert!(owed(&heap).is_empty(), "a superseded value is not owed");
    let read = heap.kept_entry(&v1, &n("/doc")).await.unwrap_err();
    assert!(matches!(read, HeapError::Unavailable { .. }), "{read:?}");
}

/// A piece Interest for a forgotten value finds nothing to serve (the server Nacks it with
/// `NoRoute`); the entry itself is still served.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forgotten_piece_is_not_served() {
    let (_devs, node, heap) = alone().await;
    let (v1, _) = superseded(&heap).await;
    let piece = piece_name(&entry_name(&v1), PieceKind::Manifest(0));
    let served = |node: &Node| {
        node.inner
            .served_piece(&space(), &v1.device, v1.seq, &piece)
    };
    assert!(served(&node).is_some(), "served while held");
    heap.forget(Forget::Entries(vec![v1.clone()]), true)
        .await
        .unwrap();
    assert!(served(&node).is_none(), "not served once forgotten");
    assert!(
        node.inner.served(&space(), &v1.device, v1.seq).is_some(),
        "the entry is"
    );
}

// -- Owed again ----------------------------------------------------------------------------------

/// A withdrawal that makes a forgotten value a head again owes its pieces again: what is owed is
/// a function of what is held.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_withdrawal_owes_a_forgotten_value_again() {
    let (devs, node, heap) = alone().await;
    let v1 = heap.put(&n("/doc"), value(1), pieces()).await.unwrap();
    let (over, packet) = forge(
        &devs[1],
        1,
        None,
        vec![v1.clone()],
        put_body("/doc", "newer"),
    );
    assert_eq!(take(&node, packet).await, Outcome::Applied);
    heap.forget(Forget::Entries(vec![v1.clone()]), true)
        .await
        .unwrap();
    assert!(owed(&heap).is_empty());

    withdraw(&node, &heap, &over);
    assert_eq!(owed(&heap), vec![v1.clone()], "a head again, it is owed");
    let read = heap.kept(&n("/doc")).await.unwrap_err();
    assert!(matches!(read, HeapError::Unavailable { .. }), "{read:?}");
}

/// `kept_entry` of a forgotten value asks for it again: it is owed while the caller asks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kept_entry_asks_for_a_forgotten_value_again() {
    let (_devs, _node, heap) = alone().await;
    let (v1, _) = superseded(&heap).await;
    heap.forget(Forget::Entries(vec![v1.clone()]), true)
        .await
        .unwrap();
    assert!(owed(&heap).is_empty());
    let read = heap.kept_entry(&v1, &n("/doc")).await.unwrap_err();
    assert!(matches!(read, HeapError::Unavailable { .. }), "{read:?}");
    assert_eq!(owed(&heap), vec![v1.clone()], "asked, it is owed");
}

/// A piece that arrives for a forgotten value no one owes (one in flight when it was forgotten)
/// is dropped and the value is not marked whole; once owed again, it is kept and marked whole,
/// and `forgotten/` goes in the same batch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_piece_for_a_forgotten_value_is_kept_only_while_it_is_owed() {
    let (devs, node, heap) = alone().await;
    let dev = &devs[0];
    let (v1, _) = superseded(&heap).await;
    let blob = blob_of(&heap, &v1, "/doc");
    let kept: Vec<(ndn_foundation_types::Name, Bytes)> = dev
        .store
        .scan_under(&entry_name(&v1), 0)
        .into_iter()
        .filter(|(name, _)| parse_piece_name(name).is_some())
        .collect();
    heap.forget(Forget::Entries(vec![v1.clone()]), true)
        .await
        .unwrap();

    let ops = || {
        kept.iter()
            .map(|(name, wire)| StoreOp::Insert(name.clone(), wire.clone()))
            .collect::<Vec<_>>()
    };
    node.inner.keep_pieces(&space(), ops());
    node.inner.assembled(&space(), &blob);
    assert_eq!(held_pieces(dev, &v1), 0, "not owed: dropped");
    assert!(!whole_marker(dev, &v1) && forgotten_marker(dev, &v1));

    heap.kept_entry(&v1, &n("/doc")).await.unwrap_err();
    node.inner.keep_pieces(&space(), ops());
    node.inner.assembled(&space(), &blob);
    assert_eq!(held_pieces(dev, &v1), kept.len(), "owed: kept");
    assert!(whole_marker(dev, &v1) && !forgotten_marker(dev, &v1));
    assert_eq!(
        heap.kept_entry(&v1, &n("/doc")).await.unwrap().bytes,
        value(1)
    );
}

/// The last piece of a forgotten value owed again arrives while an earlier piece of it is
/// missing (dropped in flight while it was not owed): the value is not marked whole, stays
/// owed, and the gathering is told to go on (review M1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forgotten_value_is_marked_whole_only_with_every_piece_held() {
    let (devs, node, heap) = alone().await;
    let dev = &devs[0];
    let (v1, _) = superseded(&heap).await;
    let blob = blob_of(&heap, &v1, "/doc");
    let kept: Vec<(ndn_foundation_types::Name, Bytes)> = dev
        .store
        .scan_under(&entry_name(&v1), 0)
        .into_iter()
        .filter(|(name, _)| parse_piece_name(name).is_some())
        .collect();
    assert!(kept.len() > 1);
    heap.forget(Forget::Entries(vec![v1.clone()]), true)
        .await
        .unwrap();

    heap.kept_entry(&v1, &n("/doc")).await.unwrap_err();
    let some: Vec<StoreOp> = kept[1..]
        .iter()
        .map(|(name, wire)| StoreOp::Insert(name.clone(), wire.clone()))
        .collect();
    node.inner.keep_pieces(&space(), some);
    assert!(
        !node.inner.assembled(&space(), &blob),
        "a piece is missing: not whole"
    );
    assert!(!whole_marker(dev, &v1) && forgotten_marker(dev, &v1));
    assert_eq!(owed(&heap), vec![v1.clone()], "still owed");
    let read = heap.kept_entry(&v1, &n("/doc")).await.unwrap_err();
    assert!(matches!(read, HeapError::Unavailable { .. }), "{read:?}");
}

/// A value that becomes a head again between the choice of what to forget and its batch (a
/// withdrawal of what superseded it lands there) keeps its pieces: `forget` decides under the
/// log's lock as it applies (review M1). `Entries` refuses it as a current value, `Below`
/// leaves it out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_value_that_is_a_head_again_before_the_batch_keeps_its_pieces() {
    for below in [false, true] {
        let (devs, node, heap) = alone().await;
        let v1 = heap.put(&n("/doc"), value(1), pieces()).await.unwrap();
        let (over, packet) = forge(
            &devs[1],
            1,
            None,
            vec![v1.clone()],
            put_body("/doc", "newer"),
        );
        assert_eq!(take(&node, packet).await, Outcome::Applied);
        let before = held_pieces(&devs[0], &v1);
        assert!(before > 0);

        let held = heap.held();
        let (space_inner, node_inner) = (std::sync::Arc::clone(&held.inner), node.inner.clone());
        *held.inner.forget_seam.lock() = Some(Box::new(move || {
            let routed = {
                let mut log = space_inner.log.lock();
                let fx = log.withdraw(&over.device, over.seq, Refusal::NotMember);
                space_inner.route(&node_inner, &log, fx, false)
            };
            space_inner.finish(&node_inner, routed);
        }));
        let which = if below {
            Forget::Below {
                path_prefix: n("/doc"),
                keep_last: 0,
            }
        } else {
            Forget::Entries(vec![v1.clone()])
        };
        let got = heap.forget(which, true).await;
        if below {
            assert!(got.unwrap().entries.is_empty(), "a head again: left out");
        } else {
            assert!(
                matches!(&got, Err(HeapError::BadRequest { why }) if why.contains("current value")),
                "{got:?}"
            );
        }
        assert_eq!(held_pieces(&devs[0], &v1), before, "below={below}: kept");
        assert!(whole_marker(&devs[0], &v1) && !forgotten_marker(&devs[0], &v1));
        assert_eq!(
            heap.kept(&n("/doc")).await.unwrap().unwrap().bytes,
            value(1),
            "the head again is read"
        );
    }
}

/// A piece is proved against the `ROOT` of the entry the node still holds: after a forget a
/// forged piece is refused and the genuine one accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forged_piece_of_a_forgotten_value_is_refused() {
    let (devs, _node, heap) = alone().await;
    let (v1, _) = superseded(&heap).await;
    let root = piece_name(&entry_name(&v1), PieceKind::Manifest(0));
    let genuine = devs[0].store.get(&root).expect("held");
    heap.forget(Forget::Entries(vec![v1.clone()]), true)
        .await
        .unwrap();

    let blob = blob_of(&heap, &v1, "/doc");
    let body = ChunksBody {
        size: blob.size,
        root: blob.root,
    };
    let mut plan = Assembler::new(entry_name(&v1), body).unwrap();
    let forged =
        ndn_packet::encode::DataBuilder::new(root.clone(), &[7u8; 64]).sign_digest_sha256();
    assert!(
        matches!(plan.offer(forged), Err(PieceError::Wrong { .. })),
        "a forged root is refused"
    );
    assert!(plan.offer(genuine).is_ok(), "the genuine one is accepted");
}

// -- Below, own values, sealed -------------------------------------------------------------------

/// `Below` keeps the nearest `keep_last` superseded versions of each path under the prefix and
/// forgets the older ones in pieces; paths outside are untouched; a second call finds nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn below_keeps_the_last_versions_of_each_path_under_the_prefix() {
    let (devs, _node, heap) = alone().await;
    let mut a = Vec::new();
    for k in 1..=4 {
        a.push(heap.put(&n("/tiles/a"), value(k), pieces()).await.unwrap());
    }
    let b1 = heap.put(&n("/tiles/b"), value(9), pieces()).await.unwrap();
    heap.put(
        &n("/tiles/b"),
        Bytes::from_static(b"x"),
        PutOptions::default(),
    )
    .await
    .unwrap();
    let o1 = heap.put(&n("/other"), value(5), pieces()).await.unwrap();
    heap.put(
        &n("/other"),
        Bytes::from_static(b"y"),
        PutOptions::default(),
    )
    .await
    .unwrap();

    let gone = heap
        .forget(
            Forget::Below {
                path_prefix: n("/tiles"),
                keep_last: 1,
            },
            true,
        )
        .await
        .unwrap();
    let mut got = gone.entries.clone();
    got.sort_by_key(|id| id.seq);
    assert_eq!(got, vec![a[0].clone(), a[1].clone()], "{gone:?}");
    for id in [&a[2], &a[3], &b1, &o1] {
        assert!(held_pieces(&devs[0], id) > 0, "{id:?} kept");
    }
    for id in [&a[0], &a[1]] {
        assert_eq!(held_pieces(&devs[0], id), 0);
    }
    let again = heap
        .forget(
            Forget::Below {
                path_prefix: n("/tiles"),
                keep_last: 1,
            },
            true,
        )
        .await
        .unwrap();
    assert!(again.entries.is_empty(), "{again:?}");

    // The empty prefix is every path; keep_last 0 keeps no superseded version.
    let all = heap
        .forget(
            Forget::Below {
                path_prefix: ndn_foundation_types::Name::root(),
                keep_last: 0,
            },
            true,
        )
        .await
        .unwrap();
    let mut got = all.entries.clone();
    got.sort_by_key(|id| id.seq);
    assert_eq!(got, vec![a[2].clone(), b1.clone(), o1.clone()], "{all:?}");
}

/// Forgetting a value this device wrote while the node names no holder may lose its last copy:
/// refused unless the caller opts in (review L4), saying why and what to do, with nothing
/// removed, for `Entries` and `Below` alike; with the opt-in it is forgotten and warned of.
/// With a holder named no opt-in is needed and nothing warns (another device's value:
/// `mesh_forget_tests`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forgetting_an_own_value_without_a_holder_needs_the_opt_in() {
    let (devs, node, heap) = alone().await;
    let (v1, _) = superseded(&heap).await;
    let before = held_pieces(&devs[0], &v1);
    for which in [
        Forget::Entries(vec![v1.clone()]),
        Forget::Below {
            path_prefix: n("/doc"),
            keep_last: 0,
        },
    ] {
        let refused = heap.forget(which.clone(), false).await;
        assert!(
            matches!(&refused, Err(HeapError::BadRequest { why })
                if why.contains("last copy") && why.contains("allow_last_copy")
                    && why.contains("holder")),
            "{which:?}: {refused:?}"
        );
        assert_eq!(
            held_pieces(&devs[0], &v1),
            before,
            "{which:?}: nothing removed"
        );
        assert!(whole_marker(&devs[0], &v1));
    }
    let gone = heap
        .forget(Forget::Entries(vec![v1.clone()]), true)
        .await
        .unwrap();
    assert!(gone.last_copy_risk, "own, and no holder named");
    assert_eq!(held_pieces(&devs[0], &v1), 0);
    drop(heap);
    node.close().await;

    let mut config = cfg();
    config.holders = vec![n("/alice/nas")];
    let (node, _) = boot(&devs[0], config).await;
    let heap = node.open(&space()).await.unwrap();
    let w2 = heap.put(&n("/doc2"), value(2), pieces()).await.unwrap();
    heap.put(&n("/doc2"), Bytes::from_static(b"z"), PutOptions::default())
        .await
        .unwrap();
    let gone = heap
        .forget(Forget::Entries(vec![w2.clone()]), false)
        .await
        .unwrap();
    assert!(!gone.last_copy_risk, "a holder is named");
}

/// In a sealed space the pieces are ciphertext; a reader forgets them as in a public one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sealed_value_is_forgotten_as_a_public_one() {
    let devs = world(&["/alice/laptop"]).await;
    let (_node, _) = boot(&devs[0], cfg()).await;
    let heap = _node.create(&space(), private(&[])).await.unwrap();
    let (v1, _) = superseded(&heap).await;
    assert!(held_pieces(&devs[0], &v1) > 0);
    let gone = heap
        .forget(Forget::Entries(vec![v1.clone()]), true)
        .await
        .unwrap();
    assert_eq!(gone.entries, vec![v1.clone()]);
    assert_eq!(held_pieces(&devs[0], &v1), 0);
    let read = heap.kept_entry(&v1, &n("/doc")).await.unwrap_err();
    assert!(matches!(read, HeapError::Unavailable { .. }), "{read:?}");
}

/// Forgetting names the pieces from the value's size: it reads no piece (review L3), so a
/// forget of 64 values of 64 MiB costs their names, not their octets.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forgetting_reads_no_piece() {
    use std::sync::Arc;

    use ndn_sync::{DataStore, MemoryStore};

    use crate::test_kit::Metered;

    let mut devs = world(&["/alice/laptop"]).await;
    let metered = Arc::new(Metered::new(Arc::new(MemoryStore::new())));
    devs[0].store = Arc::clone(&metered) as Arc<dyn DataStore>;
    let (_node, _) = boot(&devs[0], cfg()).await;
    let heap = _node.create(&space(), public()).await.unwrap();
    let size = 300_000;
    let v1 = heap
        .put(&n("/doc"), Bytes::from(vec![3u8; size]), pieces())
        .await
        .unwrap();
    heap.put(
        &n("/doc"),
        Bytes::from_static(b"two"),
        PutOptions::default(),
    )
    .await
    .unwrap();
    let before = held_pieces(&devs[0], &v1);
    assert!(before > 70, "{before} pieces");

    metered.reset();
    let gone = heap
        .forget(Forget::Entries(vec![v1.clone()]), true)
        .await
        .unwrap();
    let read = metered.octets_read();
    assert!(
        read < size / 10,
        "forget read {read} octets from the store for a value of {size} in pieces"
    );
    assert_eq!(gone.pieces, before as u64, "every piece held is counted");
    assert_eq!(held_pieces(&devs[0], &v1), 0);
}

/// `Below` reads at most `FORGET_VISIT_MAX` entries per call, whatever the history (review M3):
/// a path with four times as many inline versions over its oldest value in pieces takes
/// several calls, each told `more`, and the walk goes on where it stopped until it reaches
/// that value.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn below_reads_a_bounded_number_of_entries_per_call_and_goes_on() {
    use std::sync::Arc;

    use ndn_sync::{DataStore, MemoryStore};

    use crate::test_kit::Metered;

    let mut devs = world(&["/alice/laptop"]).await;
    let metered = Arc::new(Metered::new(Arc::new(MemoryStore::new())));
    devs[0].store = Arc::clone(&metered) as Arc<dyn DataStore>;
    let (_node, _) = boot(&devs[0], cfg()).await;
    let heap = _node.create(&space(), public()).await.unwrap();
    let oldest = heap.put(&n("/p"), value(1), pieces()).await.unwrap();
    for k in 0..4 * FORGET_VISIT_MAX {
        heap.put(
            &n("/p"),
            Bytes::from(format!("v{k}")),
            PutOptions::default(),
        )
        .await
        .unwrap();
    }
    let below = || Forget::Below {
        path_prefix: n("/p"),
        keep_last: 0,
    };

    let mut reads = Vec::new();
    let mut got = Vec::new();
    loop {
        metered.reset();
        let gone = heap.forget(below(), true).await.unwrap();
        reads.push(metered.octets_read());
        got.extend(gone.entries);
        if !gone.more {
            break;
        }
        assert!(reads.len() < 10, "the walk ends: {reads:?}");
    }
    let total: usize = reads.iter().sum();
    assert!(
        reads.len() >= 4 && reads[0] * 3 < total,
        "each call reads a bounded part of the history: {reads:?}"
    );
    assert_eq!(got, vec![oldest.clone()], "{reads:?}");
    assert_eq!(held_pieces(&devs[0], &oldest), 0);
}

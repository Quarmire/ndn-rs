//! What a stream gives of what is kept in the collection, and how that meets the live half. The data
//! core is a table, and every case goes through `Live::get`.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures::{FutureExt, StreamExt};
use ndn_packet::Name;
use ndn_refusal::{NextStep, Reason, Refused};

use crate::api::{Got, Kept, Mode, Notice, Select};
use crate::core::table::{Signatures, version};
use crate::items::Items;
use crate::kit::*;

fn n(path: &str) -> Name {
    path.parse().unwrap()
}

/// Alice's laptop, which writes in the collection and is alone in the world.
struct Solo {
    peer: Peer,
}

impl Solo {
    async fn new() -> Solo {
        let me = alice();
        Solo {
            peer: Peer::open(&me, &[&me], &[], &Signatures::default()).await,
        }
    }

    fn put(&self, path: &str, nth: u8, value: &str) {
        self.peer.core.put(&policy(), path, nth, value);
    }

    fn stand(&self, oid: &str, path: &str, heads: &[(&str, u8, &str)]) {
        self.peer.core.stand(&policy(), oid, path, heads);
    }

    async fn get(&self, what: Select) -> Items {
        self.peer.live.get(what).await.unwrap()
    }

    async fn all(&self) -> Items {
        self.get(Select::Prefix(Name::root())).await
    }

    async fn emit(&self, path: &str, bytes: &str, mode: Mode) {
        let bytes = Bytes::copy_from_slice(bytes.as_bytes());
        self.peer.live.emit(&n(path), bytes, mode).await.unwrap();
    }
}

fn not_a_reader() -> Refused {
    Refused {
        reason: Reason::new(NextStep::AskOwner, 129),
        why: "you were removed".into(),
        retry_after_ms: None,
    }
}

async fn kept(items: &mut Items) -> Kept {
    match items.next().now_or_never() {
        Some(Some(Ok(Got::Kept(kept)))) => kept,
        other => panic!("{other:?}"),
    }
}

/// What `items` has now, sorted: past the first values, paths are told as their turn comes.
fn in_order(items: &mut Items) -> Vec<String> {
    let mut got = told(items);
    got.sort();
    got
}

/// What is kept comes first, in the order of the paths, and all of it before a message emitted
/// meanwhile. What lies elsewhere is not given.
#[tokio::test(start_paused = true)]
async fn what_is_kept_comes_first_in_the_order_of_the_paths() {
    let solo = Solo::new().await;
    for path in ["/b/2", "/a", "/b", "/c", "/b/10"] {
        solo.put(path, 1, path);
    }
    let mut items = solo.get(Select::Prefix(n("/b"))).await;
    solo.emit("/b/0", "live", Mode::Reliable).await;
    solo.emit("/b/1", "live", Mode::Latest).await;
    after(100).await;
    let mut got = told(&mut items);
    let live = got.split_off(3);
    assert_eq!(got, ["/b holds /b", "/b/2 holds /b/2", "/b/10 holds /b/10"]);
    assert_eq!(live.len(), 2);
    assert!(live.iter().all(|w| w.contains("=live@")), "{live:?}");
    let mut one = solo.get(Select::Path(n("/b"))).await;
    after(100).await;
    assert_eq!(told(&mut one), ["/b holds /b"]);
}

/// Everything a value is given with; a removed one is given as empty octets.
#[tokio::test(start_paused = true)]
async fn a_value_says_who_wrote_it_and_what_else_stands() {
    let solo = Solo::new().await;
    let heads = [("/bob/phone", 7, "his"), ("/alice/laptop", 3, "mine")];
    solo.stand("/a", "/a", &heads);
    solo.put("/gone", 1, "");
    let mut items = solo.all().await;
    let p = policy();
    let (his, mine) = (
        version(&p, "/a", "/bob/phone", 7),
        version(&p, "/a", "/alice/laptop", 3),
    );
    let want = Kept {
        path: n("/a"),
        value: Some(Bytes::from_static(b"his")),
        version: Some(his.clone()),
        by: n("/bob"),
        device: n("/bob/phone"),
        said_again_by: None,
        heads: vec![his, mine],
        omitted: 0,
    };
    assert_eq!(kept(&mut items).await, want);
    let gone = kept(&mut items).await;
    assert_eq!((gone.path, gone.value), (n("/gone"), Some(Bytes::new())));
    assert!(told(&mut items).is_empty());
}

/// Neither half waits until the other has nothing more.
#[tokio::test(start_paused = true)]
async fn neither_half_starves_the_other() {
    let solo = Solo::new().await;
    let mut items = solo.all().await;
    for i in 0..50 {
        solo.put(&format!("/k/{i}"), 1, "k");
        solo.emit("/m", "m", Mode::Reliable).await;
    }
    after(100).await;
    let got = told(&mut items);
    assert_eq!(got.len(), 100);
    for part in got.chunks(4) {
        assert_eq!(part.iter().filter(|w| w.contains("holds")).count(), 2);
    }
}

/// A path that always changes lets the others be read.
#[tokio::test(start_paused = true)]
async fn a_path_that_always_changes_hides_no_other() {
    let solo = Solo::new().await;
    let mut items = solo.all().await;
    solo.put("/z", 1, "z");
    let mut seen = Vec::new();
    for i in 0..4 {
        solo.put("/a", i, "a");
        after(1).await;
        seen.push(kept(&mut items).await.path);
    }
    assert!(seen.contains(&n("/z")), "{seen:?}");
}

/// A path that changed ten thousand times while the reader slept is told once, as it is now; a
/// version that stands no more is never told after a newer one, and one that was told is not told
/// again.
#[tokio::test(start_paused = true)]
async fn a_path_is_told_once_as_it_is_now() {
    let solo = Solo::new().await;
    let mut items = solo.all().await;
    for i in 0..10_000u32 {
        solo.put("/a", (i % 251) as u8, &i.to_string());
        if i % 100 == 0 {
            after(1).await;
        }
    }
    solo.put("/a", 252, "last");
    after(10).await;
    assert_eq!(items.kept_sizes(), (1, 0), "one path waits");
    assert_eq!(told(&mut items), ["/a holds last"]);
    assert_eq!(items.kept_sizes(), (0, 1));
    // The same again, and a look at everything, tell nothing.
    solo.put("/a", 252, "last");
    after(10).await;
    solo.peer.core.all_changed();
    after(10).await;
    assert!(told(&mut items).is_empty());
    // One more head beside it is news.
    let heads = [("/alice/laptop", 252, "last"), ("/bob/phone", 9, "his")];
    solo.stand("/a", "/a", &heads);
    after(10).await;
    let again = kept(&mut items).await;
    assert_eq!(
        (again.value.unwrap(), again.heads.len()),
        ("last".into(), 2)
    );
}

/// A value that comes late, one that stands late, and one that is refused after it was told: with
/// something beneath, that is told, else that nothing stands there. What was never told is not told
/// as empty.
#[tokio::test(start_paused = true)]
async fn what_stands_late_or_no_more_is_told() {
    let solo = Solo::new().await;
    let mut items = solo.all().await;
    solo.put("/a", 1, "one");
    after(10).await;
    assert_eq!(told(&mut items), ["/a holds one"]);
    solo.put("/a", 2, "two");
    after(10).await;
    assert_eq!(told(&mut items), ["/a holds two"]);
    solo.put("/a", 1, "one");
    after(10).await;
    assert_eq!(told(&mut items), ["/a holds one"]);
    solo.stand("/a", "/a", &[]);
    after(10).await;
    let gone = kept(&mut items).await;
    let want = Kept {
        path: n("/a"),
        value: None,
        version: None,
        by: Name::root(),
        device: Name::root(),
        said_again_by: None,
        heads: Vec::new(),
        omitted: 0,
    };
    assert_eq!(gone, want);
    solo.put("/b", 1, "never read");
    after(10).await;
    solo.stand("/b", "/b", &[]);
    after(10).await;
    assert!(told(&mut items).is_empty());
    // Many changes at once.
    solo.put("/c", 1, "c");
    solo.put("/d", 1, "d");
    solo.peer.core.all_changed();
    after(10).await;
    assert_eq!(told(&mut items), ["/c holds c", "/d holds d"]);
}

/// A path that was both put and emitted is two items, also with equal octets, and this device's own
/// message is given once.
#[tokio::test(start_paused = true)]
async fn a_put_and_an_emission_are_two_items() {
    let solo = Solo::new().await;
    let mut items = solo.all().await;
    solo.put("/a", 1, "same");
    solo.emit("/a", "same", Mode::Latest).await;
    after(100).await;
    let mut got = told(&mut items);
    got.sort();
    assert_eq!(got.len(), 2, "{got:?}");
    assert_eq!(got[0], "/a holds same");
    assert!(got[1].starts_with("/a=same@"));
}

/// Two objects at one path: what stands is one of them, the same whatever came first; a removed one
/// counts only when both are.
#[tokio::test(start_paused = true)]
async fn two_objects_at_one_path_show_one_value() {
    let of = |solo: &Solo, oid: &str, nth, value: &str| {
        solo.stand(oid, "/a", &[("/alice/laptop", nth, value)]);
    };
    for order in [["/x", "/y"], ["/y", "/x"]] {
        let solo = Solo::new().await;
        let mut items = solo.all().await;
        for oid in order {
            let nth = if oid == "/x" { 5 } else { 9 };
            of(&solo, oid, nth, oid);
            after(10).await;
        }
        let got = told(&mut items);
        assert_eq!(got.last().unwrap(), "/a holds /y", "{order:?}");
        let mut late = solo.all().await;
        assert_eq!(kept(&mut late).await.heads.len(), 2);
        of(&solo, "/y", 10, "");
        after(10).await;
        assert_eq!(told(&mut items), ["/a holds /x"]);
        of(&solo, "/x", 6, "");
        after(10).await;
        assert_eq!(told(&mut items), ["/a holds "]);
    }
}

/// A later version lies at another path: the old one is told as empty and the new one with the
/// value; one that lies nowhere is told at no path.
#[tokio::test(start_paused = true)]
async fn an_object_that_moves_leaves_its_old_path() {
    let solo = Solo::new().await;
    let mut items = solo.all().await;
    solo.stand("/x", "/old", &[("/alice/laptop", 1, "v1")]);
    after(10).await;
    assert_eq!(told(&mut items), ["/old holds v1"]);
    solo.stand("/x", "/new", &[("/alice/laptop", 2, "v2")]);
    after(10).await;
    assert_eq!(told(&mut items), ["/new holds v2", "/old is empty"]);
    solo.stand("/x", "/new", &[]);
    after(10).await;
    assert_eq!(told(&mut items), ["/new is empty"]);
}

/// While the path of a new version cannot be read, what stood is not told as empty, and every stream
/// hears once that something is there; when it can be read it is given, and nothing is hidden.
#[tokio::test(start_paused = true)]
async fn an_object_whose_path_is_still_to_come_stays_where_it_was() {
    let solo = Solo::new().await;
    let mut items = solo.all().await;
    solo.put("/a", 1, "one");
    after(10).await;
    assert_eq!(told(&mut items), ["/a holds one"]);
    solo.peer.core.hide(&policy(), &["/a", "/b"]);
    solo.put("/a", 2, "two");
    solo.put("/b", 1, "b");
    after(5_000).await;
    assert_eq!(told(&mut items), ["/ hides something"]);
    // One that begins now, and at another path, for it may be there.
    let mut one = solo.get(Select::Path(n("/c"))).await;
    after(10).await;
    assert_eq!(told(&mut one), ["/ hides something"]);
    solo.peer.core.hide(&policy(), &["/b"]);
    after(10).await;
    let got = in_order(&mut items);
    assert_eq!(got.last().unwrap(), "/a holds two");
    solo.peer.core.hide(&policy(), &[]);
    after(10).await;
    assert_eq!(in_order(&mut items), ["/ is empty", "/b holds b"]);
    assert_eq!(told(&mut one).last().unwrap(), "/ is empty");
}

/// Who isn't known to be a reader is not told that something is there.
#[tokio::test(start_paused = true)]
async fn that_something_is_hidden_hears_only_who_may_read() {
    let solo = Solo::new().await;
    let mut items = solo.all().await;
    after(10).await;
    let undecided = Refused {
        reason: Reason::new(NextStep::RetryLater, 128),
        ..not_a_reader()
    };
    solo.peer.core.bar(&policy(), Some(undecided));
    solo.peer.core.hide(&policy(), &["/b"]);
    solo.put("/b", 1, "b");
    after(5_000).await;
    assert!(told(&mut items).is_empty());
    solo.peer.core.bar(&policy(), None);
    after(5_000).await;
    assert_eq!(told(&mut items), ["/ hides something"]);
}

/// A value that is not here holds nothing else up and is given when it is; only what is read is
/// opened or fetched, and at most eight at a time.
#[tokio::test(start_paused = true)]
async fn a_value_that_is_not_here_is_fetched_beside_the_others() {
    let solo = Solo::new().await;
    let core = &solo.peer.core;
    for i in 0..30 {
        core.away(&policy(), &format!("/album/{i}"), 1, 0);
        solo.put(&format!("/album/{i}"), 1, "");
    }
    solo.put("/note", 1, "n");
    let mut one = solo.get(Select::Path(n("/note"))).await;
    after(100).await;
    assert_eq!(told(&mut one), ["/note holds n"]);
    assert_eq!(*core.opened.lock(), ["/note"]);
    assert!(core.fetched.lock().is_empty());
    let mut items = solo.all().await;
    assert_eq!(
        told(&mut items),
        ["/note holds n"],
        "the others are not waited for"
    );
    after(1_000).await;
    let got = told(&mut items);
    assert_eq!(got.len(), 30, "{got:?}");
    assert!(got.iter().all(|w| w.ends_with(" holds v1")));
    assert_eq!(core.fetched.lock().len(), 30, "each once");
    assert!(core.at_once.lock().0 <= 8);
}

/// A fetch that comes to nothing is made again, after 2 s and then ever later, with nothing else
/// moving; and at once when something of the collection moved. It ends with who reads the path.
#[tokio::test(start_paused = true)]
async fn a_fetch_that_fails_is_made_again() {
    let solo = Solo::new().await;
    let core = &solo.peer.core;
    core.away(&policy(), "/a", 1, 2);
    solo.put("/a", 1, "");
    let mut items = solo.all().await;
    assert!(told(&mut items).is_empty());
    after(1_900).await;
    assert_eq!(core.fetched.lock().len(), 1);
    after(200).await;
    assert_eq!(core.fetched.lock().len(), 2);
    after(3_800).await;
    assert_eq!(core.fetched.lock().len(), 2, "twice as long");
    after(400).await;
    assert_eq!(told(&mut items), ["/a holds v1"]);
    core.away(&policy(), "/b", 1, 1_000);
    solo.put("/b", 1, "");
    after(10).await;
    let _ = told(&mut items);
    after(100).await;
    let before = core.fetched.lock().len();
    solo.put("/c", 1, "c");
    after(100).await;
    assert_eq!(core.fetched.lock().len(), before + 1);
    // An hour: never more than a minute apart, never ceasing.
    after(3_600_000).await;
    let made = core.fetched.lock().len() - before;
    assert!((60..75).contains(&made), "{made}");
    drop(items);
    after(120_000).await;
    let ended = core.fetched.lock().len();
    after(600_000).await;
    assert_eq!(core.fetched.lock().len(), ended);
}

/// Somebody's values that take long, or never come, hold up nobody else's.
#[tokio::test(start_paused = true)]
async fn one_writers_values_do_not_hold_up_anothers() {
    let solo = Solo::new().await;
    let core = &solo.peer.core;
    *core.slow.lock() = Some(n("/mallory"));
    for i in 0..100 {
        let path = format!("/m/{i}");
        core.away_of(&policy(), &path, "/mallory/x", 1, 1_000);
        solo.stand(&path, &path, &[("/mallory/x", 1, "v")]);
    }
    let mut items = solo.all().await;
    assert!(told(&mut items).is_empty());
    after(1_000).await;
    for i in 0..20 {
        core.away(&policy(), &format!("/a/{i}"), 1, 0);
        solo.put(&format!("/a/{i}"), 1, "v");
    }
    after(10).await;
    assert!(told(&mut items).is_empty());
    after(200).await;
    assert_eq!(told(&mut items).len(), 20);
    assert!(core.at_once.lock().0 <= 8);
}

/// A hold begins while the first of the values is read: when it ends they are given from there on,
/// in order, and before what is emitted.
#[tokio::test(start_paused = true)]
async fn a_hold_in_the_middle_of_the_first_values_keeps_their_order() {
    let solo = Solo::new().await;
    let core = &solo.peer.core;
    for path in ["/a", "/b", "/c"] {
        solo.put(path, 1, "v");
    }
    let gate = Arc::new(tokio::sync::Semaphore::new(1));
    *core.opens.lock() = Some(Arc::clone(&gate));
    let mut items = solo.all().await;
    assert_eq!(told(&mut items), ["/a holds v"], "/b is being read");
    core.hold(&policy(), true);
    after(10).await;
    gate.add_permits(100);
    assert!(told(&mut items).is_empty());
    solo.emit("/m", "live", Mode::Reliable).await;
    core.hold(&policy(), false);
    after(10).await;
    let got = told(&mut items);
    assert_eq!(got[..2], ["/b holds v", "/c holds v"], "{got:?}");
    assert_eq!(got.len(), 3);
}

/// Counts how often a reader is woken.
#[derive(Default)]
struct Wakes(std::sync::atomic::AtomicUsize);

impl std::task::Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// A change wakes who reads its path and nobody else.
#[tokio::test(start_paused = true)]
async fn a_change_elsewhere_wakes_nobody() {
    let solo = Solo::new().await;
    solo.put("/x", 1, "x");
    let mut items = solo.get(Select::Path(n("/x"))).await;
    assert_eq!(told(&mut items), ["/x holds x"]);
    let wakes = Arc::new(Wakes::default());
    let waker = std::task::Waker::from(Arc::clone(&wakes));
    let mut cx = std::task::Context::from_waker(&waker);
    assert!(items.poll_next_unpin(&mut cx).is_pending());
    for i in 0..10 {
        solo.put("/y", i, "y");
        after(10).await;
    }
    let woken = || wakes.0.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(woken(), 0);
    solo.put("/x", 2, "x");
    after(10).await;
    assert_eq!(woken(), 1);
}

/// What stands where two objects lie could not be read: it is asked again soon though nothing moves.
#[tokio::test(start_paused = true)]
async fn what_could_not_be_ranked_is_asked_again() {
    let solo = Solo::new().await;
    solo.stand("/x", "/a", &[("/alice/laptop", 5, "x")]);
    let mut items = solo.all().await;
    assert_eq!(told(&mut items), ["/a holds x"]);
    let fails = &solo.peer.core.fails;
    fails.store(true, std::sync::atomic::Ordering::SeqCst);
    solo.stand("/y", "/a", &[("/alice/laptop", 9, "y")]);
    after(100).await;
    assert!(told(&mut items).is_empty());
    fails.store(false, std::sync::atomic::Ordering::SeqCst);
    after(2_500).await;
    assert_eq!(told(&mut items), ["/a holds y"]);
}

/// Any version a stream named can be read, not only the one it showed.
#[tokio::test(start_paused = true)]
async fn the_value_of_another_head_can_be_read() {
    let solo = Solo::new().await;
    let core = &solo.peer.core;
    let heads = [("/bob/phone", 7, "his"), ("/alice/laptop", 3, "mine")];
    solo.stand("/a", "/a", &heads);
    let mut items = solo.all().await;
    let shown = kept(&mut items).await;
    let other = solo.peer.live.value(&shown.heads[1]).await.unwrap();
    assert_eq!(other, "mine");
    core.bar(&policy(), Some(not_a_reader()));
    let refused = solo.peer.live.value(&shown.heads[1]).await;
    assert_eq!(refused.unwrap_err(), not_a_reader());
}

/// A value nobody has whole for ever is not asked for again until something else stands there.
#[tokio::test(start_paused = true)]
async fn a_value_that_can_never_be_had_is_let_be() {
    let solo = Solo::new().await;
    let core = &solo.peer.core;
    core.damage(&policy(), "/a", 1);
    solo.put("/a", 1, "");
    let mut items = solo.all().await;
    for _ in 0..100 {
        assert!(told(&mut items).is_empty());
        after(1_000).await;
    }
    assert_eq!(core.fetched.lock().len(), 1);
    solo.put("/a", 2, "two");
    after(10).await;
    assert_eq!(told(&mut items), ["/a holds two"]);
}

/// While the collection is on hold nothing is read and nothing told as empty; when it ends each path
/// that differs is told once. A stream opened in the hold gets its values first, too.
#[tokio::test(start_paused = true)]
async fn nothing_is_told_of_a_collection_on_hold() {
    let solo = Solo::new().await;
    let core = &solo.peer.core;
    solo.put("/a", 1, "a");
    solo.put("/b", 1, "b");
    let mut before = solo.all().await;
    assert_eq!(told(&mut before), ["/a holds a", "/b holds b"]);
    solo.put("/late", 1, "x");
    core.hold(&policy(), true);
    after(100).await;
    let mut during = solo.all().await;
    core.all_changed();
    after(5_000).await;
    solo.stand("/a", "/a", &[]);
    solo.put("/c", 1, "c");
    solo.emit("/m", "live", Mode::Reliable).await;
    after(5_000).await;
    assert!(told(&mut before).iter().all(|w| w.starts_with("/m=live@")));
    assert!(told(&mut during).is_empty());
    core.hold(&policy(), false);
    after(100).await;
    assert_eq!(
        in_order(&mut before),
        ["/a is empty", "/c holds c", "/late holds x"]
    );
    let got = told(&mut during);
    assert_eq!(got[..3], ["/b holds b", "/c holds c", "/late holds x"]);
    assert_eq!(got.len(), 4);
}

/// Whoever may not read is refused at once; whoever may no longer is told so, and the stream ends.
#[tokio::test(start_paused = true)]
async fn a_reader_who_is_removed_is_told_and_the_stream_ends() {
    let solo = Solo::new().await;
    let core = &solo.peer.core;
    solo.put("/a", 1, "a");
    let mut items = solo.all().await;
    after(10).await;
    assert_eq!(told(&mut items), ["/a holds a"]);
    solo.put("/a", 2, "b");
    core.bar(&policy(), Some(not_a_reader()));
    after(10).await;
    let next = items.next().await;
    assert_eq!(
        next,
        Some(Err(Notice::KeptEnded {
            why: not_a_reader()
        }))
    );
    assert_eq!(items.next().await, None);
    let again = solo.peer.live.get(Select::Prefix(Name::root())).await;
    assert_eq!(again.unwrap_err(), not_a_reader());
    assert!(!solo.peer.channels.hub.rx.wanted(&policy()));
    // Not known yet is no reason to end one.
    core.bar(&policy(), None);
    let mut items = solo.all().await;
    let _ = told(&mut items);
    core.bar(
        &policy(),
        Some(crate::refusal::undecided("a packet is to come")),
    );
    after(10_000).await;
    assert!(told(&mut items).is_empty());
}

/// A reader that waits is woken by a change, and a stream that nobody holds is let go.
#[tokio::test(start_paused = true)]
async fn a_change_wakes_the_reader() {
    let solo = Solo::new().await;
    let mut items = solo.all().await;
    let reads = tokio::spawn(async move {
        let next = items.next().await;
        (next, items)
    });
    after(1_000).await;
    solo.put("/a", 1, "a");
    let (next, items) = tokio::time::timeout(Duration::from_millis(10), reads)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(next, Some(Ok(Got::Kept(_)))));
    let hub = Arc::clone(&solo.peer.channels.hub);
    assert_eq!(hub.shelves.count(), 1);
    drop(items);
    assert_eq!(hub.shelves.count(), 0);
}

/// Closing the channels ends a stream, also one that never got its first value.
#[tokio::test(start_paused = true)]
async fn closing_ends_a_stream_that_waits_for_its_first_value() {
    let solo = Solo::new().await;
    solo.peer.core.hold(&policy(), true);
    let mut items = solo.all().await;
    solo.peer.channels.close().await;
    assert_eq!(items.next().await, None);
}

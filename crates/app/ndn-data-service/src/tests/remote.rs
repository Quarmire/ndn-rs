//! Another program of the person's, over a socket.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use bytes::Bytes;
use futures::StreamExt;
use ndn_channel::{Core, Got, Notice, Select};
use ndn_data_client::wire::{self, Ask, Hello};
use ndn_data_client::{Board, RemoteCore};
use ndn_object::VersionName;
use ndn_packet::Name;
use ndn_policy::PolicyId;
use ndn_refusal::{NextStep, Refused};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

use super::world::{Dev, World, clock, oid, until};
use super::{heads, is};
use crate::budget::Of;
use crate::peer::Peer;
use crate::session::Comes;
use crate::{Agent as _, App, AppId, Event};

const MIB: usize = 1 << 20;
const EVERYBODY: &[&str] = &["alice", "bob", "carol"];

/// A pass for this process, from the agent of `d`.
fn pass(d: &Dev, pid: u32) -> [u8; 16] {
    static LAST: AtomicU8 = AtomicU8::new(0);
    let pass = [LAST.fetch_add(1, Ordering::SeqCst); 16];
    let id = AppId::Regular;
    let app = App { pid, id };
    d.kept.agent().passes.lock().insert(pass, app);
    pass
}

fn socket(d: &Dev) -> UnixStream {
    let (ours, theirs) = UnixStream::pair().unwrap();
    d.service.accept(theirs);
    ours
}

async fn next_of(of: &mut UnixStream) -> wire::Record {
    let next = wire::read_record(of, wire::RECORD_MAX).await;
    next.unwrap().unwrap()
}

async fn remote(d: &Dev, before: Option<&RemoteCore>) -> Arc<RemoteCore> {
    let pass = pass(d, std::process::id());
    let core = RemoteCore::connect(socket(d), pass, "case", before, Board::new()).await;
    core.unwrap()
}

async fn shared(w: &World) -> (Dev, Dev, PolicyId) {
    let alice = w.device("alice", "admin/laptop", EVERYBODY).await;
    let bob = w.device("bob", "member/phone", EVERYBODY).await;
    let p = alice.create("notes", &[w.ns("bob")]).await.unwrap();
    let want = heads(&alice, &p).await;
    let done = bob.service.follow(&p, &want, &alice.device()).await;
    done.unwrap();
    until(30, async || heads(&bob, &p).await == want).await;
    (alice, bob, p)
}

/// The copy of `v` that `d` holds.
fn packet(d: &Dev, v: &VersionName) -> Bytes {
    let store = d.service.parts().objects.store();
    store.fetch(v.name()).unwrap().unwrap()
}

/// Over the socket each call answers as the core itself does, in a plain and in a sealed
/// collection, and a short one doesn't wait for a long one.
#[tokio::test(start_paused = true)]
async fn rc1_the_answers_are_the_cores_own() {
    let w = World::new().await;
    let (alice, bob, plain) = shared(&w).await;
    let sealed = alice.create_shared("sealed", &[]).await.unwrap();
    alice.list(&sealed, &[w.ns("bob")]).await.unwrap();
    let short = alice.put(&plain, "/short", &[], "hi").await.unwrap();
    let long = alice.put(&plain, "/long", &[], &"l".repeat(3 * MIB)).await;
    let secret = alice.seal(&sealed, "/s", &"s".repeat(MIB)).await;
    let theirs = bob.put(&plain, "/b", &[], "of bob").await.unwrap();
    let long = long.unwrap();
    until(30, async || !alice.stands(&plain, "/b").await.is_empty()).await;

    let far = remote(&alice, None).await;
    let near = alice.service.core();
    assert_eq!(far.me(), near.me());
    assert_eq!(far.chain(), near.chain());
    assert_eq!(
        far.stands(&far.me().unwrap()),
        near.stands(&near.me().unwrap())
    );
    for p in [&plain, &sealed] {
        assert_eq!(far.parties(p).await, near.parties(p).await);
        assert_eq!(far.epoch_of(p)(), near.epoch_of(p)());
        assert_eq!(far.may_read(p).await, near.may_read(p).await);
        assert_eq!(far.objects(p, None).await, near.objects(p, None).await);
    }
    let some = [short.pid(), oid(&plain, "/none").pid(), theirs.pid()];
    let (a, b) = (
        far.objects(&plain, Some(&some)).await.unwrap().unwrap(),
        near.objects(&plain, Some(&some)).await.unwrap().unwrap(),
    );
    assert_eq!((a.objects.len(), a.later), (b.objects.len(), b.later));
    assert_eq!(
        far.together(&plain, &some).await,
        near.together(&plain, &some).await
    );
    let secrets = far.value(&sealed, &secret, false).await.unwrap();
    assert_eq!(secrets.len(), MIB);
    let two = tokio::join!(
        far.value(&plain, &long, false),
        far.value(&plain, &short, false)
    );
    assert_eq!(
        (two.0.unwrap().len(), &two.1.unwrap()[..]),
        (3 * MIB, &b"hi"[..])
    );

    let wire = packet(&alice, &theirs);
    let signer = far.authenticate(&wire, &[]).await.unwrap();
    assert_eq!(Ok(&signer), near.authenticate(&wire, &[]).await.as_ref());
    assert_eq!(far.stands(&signer), near.stands(&signer));

    // What the core opens for whoever asks is given of the collection named alone.
    for (p, v) in [(&plain, &secret), (&sealed, &short)] {
        let e = far.value(p, v, true).await.unwrap_err();
        assert!(is(&e, NextStep::FixRequest, 196), "{e}");
    }
    let policy = VersionName::parse(heads(&alice, &plain).await.remove(0)).unwrap();
    let e = far.value(&plain, &policy, false).await.unwrap_err();
    assert!(is(&e, NextStep::FixRequest, 196), "{e}");
}

/// One session is told of 256 collections at a time, and of as many as it likes one after the
/// other: what nobody uses is closed. A closed one's epoch lies above where it was, so nothing
/// is held for true by what was.
#[tokio::test(start_paused = true)]
async fn rc6_what_nobody_uses_makes_place() {
    let w = World::new().await;
    let alice = w.device("alice", "admin/laptop", EVERYBODY).await;
    let far = remote(&alice, None).await;
    let of = |i: u16| PolicyId {
        owner: w.ns("alice"),
        pid: Name::root().append(i.to_be_bytes()).append("notes"),
    };
    let full = |e: &Refused| is(e, NextStep::FixRequest, 199);
    let mut was = Vec::new();
    for i in 0..300 {
        let e = far.may_read(&of(i)).await.unwrap_err();
        assert!(!full(&e), "{i}: {e}");
        was.push(far.epoch_of(&of(i))());
    }
    let now: Vec<u64> = (0..300).map(|i| far.epoch_of(&of(i))()).collect();
    assert!(now.iter().zip(&was).all(|(now, was)| now >= was));
    let moved = now.iter().zip(&was).filter(|(now, was)| now > was);
    assert!(moved.count() >= 300 - 256);

    let used: Vec<_> = (1_000..1_256).map(|i| far.epoch_of(&of(i))).collect();
    for i in 1_000..1_256 {
        assert!(!full(&far.may_read(&of(i)).await.unwrap_err()));
    }
    assert!(full(&far.may_read(&of(2_000)).await.unwrap_err()));
    drop(used);
    assert!(!full(&far.may_read(&of(2_001)).await.unwrap_err()));
}

/// Only who was given a pass is taken in, once, and only the program it was given to.
#[tokio::test(start_paused = true)]
async fn rc2_a_pass_is_for_one_program_and_once() {
    let w = World::new().await;
    let alice = w.device("alice", "admin/laptop", EVERYBODY).await;
    let connects = async |pass| {
        let news = Board::new();
        RemoteCore::connect(socket(&alice), pass, "case", None, news).await
    };
    assert!(connects([255; 16]).await.is_err());
    let other = pass(&alice, std::process::id() + 1);
    let e = connects(other).await.unwrap_err();
    assert!(is(&e, NextStep::FixRequest, 198), "{e}");
    let mine = pass(&alice, std::process::id());
    let _core = connects(mine).await.unwrap();
    assert!(connects(mine).await.is_err(), "used");

    // Each is told which of the two is to be updated.
    for (version, update) in [(0, "update the app"), (7, "update ndn-agent")] {
        let mut other = socket(&alice);
        let hello = Hello {
            version,
            pass: pass(&alice, std::process::id()),
            label: "other".into(),
        };
        let hello = wire::record(wire::HELLO, 0, &hello.encode());
        other.write_all(&hello).await.unwrap();
        let no = next_of(&mut other).await;
        let e = wire::decode_refused(&no.body).unwrap();
        assert!(is(&e, NextStep::Upgrade, 192), "{e}");
        assert!(e.why.contains(update), "{e}");
    }

    let mut mute = socket(&alice);
    let begun = tokio::time::Instant::now();
    assert_eq!(mute.read(&mut [0]).await.unwrap(), 0);
    assert!(begun.elapsed() < Duration::from_secs(6));
}

/// cl20: a newer program is refused what isn't known here, each request by itself, and served with
/// the rest.
#[tokio::test(start_paused = true)]
async fn cl20_a_newer_program_is_served_as_far_as_it_is_known() {
    let w = World::new().await;
    let alice = w.device("alice", "admin/laptop", EVERYBODY).await;
    let mut s = greeted(&alice, socket(&alice), std::process::id()).await;
    let (typ, list) = Ask::Collections.encode();
    let with = |extra: &'static [u8]| [&list[..], extra].concat();
    let asks = [
        (99, vec![], false),
        (typ, with(&[0xCB, 1, 1]), false),
        // A kind of sharing there isn't yet.
        (
            16,
            [&[0xB3, 16][..], &[0; 16], &[0xB5, 1, 9]].concat(),
            false,
        ),
        (typ, with(&[0xCC, 1, 1]), true),
    ];
    let told = wire::record(98, 0, b"something");
    s.write_all(&told).await.unwrap();
    for (request, (typ, body, known)) in (1..).zip(asks) {
        let ask = wire::record(typ, request, &body);
        s.write_all(&ask).await.unwrap();
        let answer = loop {
            let r = next_of(&mut s).await;
            if r.request == request {
                break r;
            }
        };
        match known {
            true => assert_eq!(answer.typ, wire::DONE),
            false => {
                let e = wire::decode_refused(&answer.body).unwrap();
                assert!(is(&e, NextStep::Upgrade, 192), "{e}");
                assert!(e.why.contains("update ndn-agent"), "{e}");
            }
        }
    }
}

/// Whoever hasn't said who it is gets little: no more memory than a greeting takes, and no more
/// connections than a few at once.
#[tokio::test(start_paused = true)]
async fn rc3_nobody_takes_much_before_they_greet() {
    let w = World::new().await;
    let alice = w.device("alice", "admin/laptop", EVERYBODY).await;
    let mut long = socket(&alice);
    let head = [
        &(wire::RECORD_MAX as u32).to_be_bytes()[..],
        &[wire::HELLO, 0, 0, 0, 0],
    ];
    long.write_all(&head.concat()).await.unwrap();
    let begun = tokio::time::Instant::now();
    assert_eq!(long.read(&mut [0]).await.unwrap(), 0, "at once");
    assert!(begun.elapsed() < Duration::from_secs(1));

    let mut mute: Vec<UnixStream> = (0..100).map(|_| socket(&alice)).collect();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let mut there = 0;
    for m in &mut mute {
        let read = tokio::time::timeout(Duration::from_millis(1), m.read(&mut [0])).await;
        there += usize::from(read.is_err());
    }
    assert_eq!(there, 2, "of one process");
    // Another program is not kept out by it.
    let (mut ours, theirs) = UnixStream::pair().unwrap();
    let other = std::os::unix::process::parent_id();
    let parts = Arc::clone(alice.service.parts());
    tokio::spawn(parts.attend_to(theirs, Comes::With(Peer::new(Some(other)))));
    let hello = Hello {
        version: wire::VERSION,
        pass: pass(&alice, other),
        label: "other".into(),
    };
    let hello = wire::record(wire::HELLO, 0, &hello.encode());
    ours.write_all(&hello).await.unwrap();
    assert_eq!(next_of(&mut ours).await.typ, wire::WELCOME);
    // They are gone after 5 s, and whoever greets is taken in.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let _core = remote(&alice, None).await;
}

/// cl1: an epoch only ever rises, also when the service was started again and counts from
/// nothing.
#[tokio::test(start_paused = true)]
async fn cl1_epochs_rise_over_a_restart() {
    let w = World::new().await;
    let alice = w.device("alice", "admin/laptop", EVERYBODY).await;
    let p = alice.create("notes", &[]).await.unwrap();
    let first = remote(&alice, None).await;
    let epoch = first.epoch_of(&p);
    let (_, one) = first.parties(&p).await.unwrap();
    alice.let_write(&p, &w.ns("bob")).await.unwrap();
    let (_, two) = first.parties(&p).await.unwrap();
    assert!(one < two && two <= epoch());
    let kept = alice.kept.clone();
    alice.service.close().await.unwrap();
    first.ended().await;
    drop(alice);
    let again = kept.open().await.unwrap();
    let second = remote(&again, Some(&first)).await;
    let (who, three) = second.parties(&p).await.unwrap();
    assert!(
        three > epoch() && epoch() > two,
        "{two} {} {three}",
        epoch()
    );
    assert!(who.writers.contains(&w.ns("bob")));
    assert_eq!(second.epoch_of(&p)(), three);
}

/// cl2: whoever has any answer from after a change has its epoch too: nothing is sealed for
/// who was let go before it was asked.
#[tokio::test(start_paused = true)]
async fn cl2_an_answer_comes_after_the_epoch_it_was_made_in() {
    let w = World::new().await;
    let alice = w.device("alice", "admin/laptop", EVERYBODY).await;
    let p = alice.create("notes", &[]).await.unwrap();
    let far = remote(&alice, None).await;
    let near = alice.service.core();
    let (mut told, now) = (far.epoch_of(&p), near.epoch_of(&p));
    far.may_read(&p).await.unwrap();
    for who in ["bob", "carol"] {
        alice.let_write(&p, &w.ns(who)).await.unwrap();
        far.may_read(&p).await.unwrap();
        assert_eq!(told(), now(), "{who} may write");
        alice.lets_go(&p, &w.ns(who)).await;
        far.may_read(&p).await.unwrap();
        assert_eq!(told(), now(), "{who} may not");
        let (parties, at) = far.parties(&p).await.unwrap();
        assert!(!parties.writers.contains(&w.ns(who)));
        assert_eq!(at, told());
        told = far.epoch_of(&p);
    }
    // Of a mark nothing tells but the epoch.
    let key = w.ns("bob").append("member").append("phone");
    let key = key.append("KEY").append("1");
    let before = now();
    let me = alice.service.parts();
    me.validator.suspect(&key, clock()).unwrap();
    assert_eq!((told(), now()), (before, before + 1));
    far.may_read(&p).await.unwrap();
    assert_eq!(told(), now(), "a key is marked");
}

/// cl3: a key that is marked, and one that no longer is, stands so here within a moment.
#[tokio::test(start_paused = true)]
async fn cl3_who_stands_is_told() {
    let w = World::new().await;
    let (alice, bob, p) = shared(&w).await;
    let v = bob.put(&p, "/b", &[], "of bob").await.unwrap();
    until(30, async || !alice.stands(&p, "/b").await.is_empty()).await;
    let far = remote(&alice, None).await;
    let mut moved = far.moved();
    let signer = far.authenticate(&packet(&alice, &v), &[]).await.unwrap();
    assert!(far.stands(&signer).is_ok());
    let mut other = signer.clone();
    other.key_digest = [9; 32];
    assert!(far.stands(&other).is_err(), "nobody told of it");
    let tx = alice.kept.agent().events.lock().clone().unwrap();
    moved.borrow_and_update();
    for marked in [true, false, true] {
        let marks = match marked {
            true => vec![(signer.key.clone(), clock())],
            false => Vec::new(),
        };
        tx.send(Event::Marks(marks)).await.unwrap();
        let told = async {
            while far.stands(&signer).is_err() != marked {
                moved.changed().await.unwrap();
            }
        };
        let within = tokio::time::timeout(Duration::from_secs(1), told).await;
        within.unwrap();
    }
}

/// cl3: the same for a key its own person revoked, which only their new trust context says.
#[tokio::test(start_paused = true)]
async fn cl3b_a_key_revoked_by_its_person_stands_no_more() {
    let mut w = World::new().await;
    let (alice, bob, p) = shared(&w).await;
    let v = bob.put(&p, "/b", &[], "of bob").await.unwrap();
    until(30, async || !alice.stands(&p, "/b").await.is_empty()).await;
    let far = remote(&alice, None).await;
    let mut moved = far.moved();
    let signer = far.authenticate(&packet(&alice, &v), &[]).await.unwrap();
    let epoch = far.epoch_of(&p);
    far.may_read(&p).await.unwrap();
    let before = epoch();
    assert!(far.stands(&signer).is_ok());

    let person = w.people.get_mut("bob").unwrap();
    person.revoked.push(signer.key.clone());
    person.publish();
    let agent = alice.kept.agent();
    agent.contexts.send_replace(w.contexts(EVERYBODY));
    let told = async {
        while far.stands(&signer).is_ok() {
            moved.changed().await.unwrap();
        }
    };
    let within = tokio::time::timeout(Duration::from_secs(1), told).await;
    within.unwrap();
    far.may_read(&p).await.unwrap();
    assert!(epoch() > before, "nothing more is believed by what was");
}

/// cl16: a program that asks for a value larger than its room and reads nothing loses its
/// session after 10 s, and the next one's large value comes.
#[tokio::test(start_paused = true)]
async fn cl16_a_large_value_nobody_reads_holds_up_no_other() {
    let w = World::new().await;
    let mut kept = w.kept("alice", "admin/laptop", EVERYBODY).await;
    kept.room = MIB as u64;
    let alice = kept.open().await.unwrap();
    let p = alice.create("notes", &[]).await.unwrap();
    let v = alice
        .put(&p, "/long", &[], &"l".repeat(3 * MIB))
        .await
        .unwrap();
    let mut lazy = greeted(&alice, socket(&alice), std::process::id()).await;
    let ask = Ask::Value {
        of: p.clone(),
        version: v.clone(),
        fetch: false,
    };
    let (typ, body) = ask.encode();
    let ask = wire::record(typ, 1, &body);
    lazy.write_all(&ask).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let far = remote(&alice, None).await;
    let begun = tokio::time::Instant::now();
    let got = far.value(&p, &v, false).await.unwrap();
    assert_eq!(got.len(), 3 * MIB);
    let waited = begun.elapsed().as_secs();
    assert!((8..=11).contains(&waited), "{waited} s");
    let mut rest = Vec::new();
    lazy.read_to_end(&mut rest).await.unwrap();
    assert!(rest.len() < 3 * MIB, "its session ended");
}

/// Says hello for a program that then does what a case makes it do.
async fn greeted(d: &Dev, mut socket: UnixStream, pid: u32) -> UnixStream {
    let hello = Hello {
        version: wire::VERSION,
        pass: pass(d, pid),
        label: "case".into(),
    };
    let hello = wire::record(wire::HELLO, 0, &hello.encode());
    socket.write_all(&hello).await.unwrap();
    let welcome = next_of(&mut socket).await;
    assert_eq!(welcome.typ, wire::WELCOME);
    socket
}

/// cl8: a program that asks and asks and reads nothing is given up, whatever it asks for; what
/// it has on the way stays within its room, and another one is answered all the while.
#[tokio::test(start_paused = true)]
async fn cl8_a_program_that_reads_nothing_takes_its_room_and_no_more() {
    let w = World::new().await;
    let mut kept = w.kept("alice", "admin/laptop", EVERYBODY).await;
    kept.room = 4 * MIB as u64;
    let alice = kept.open().await.unwrap();
    let p = alice.create_shared("notes", &[]).await.unwrap();
    let store = alice.service.parts().objects.store();
    store.insert(w.people["alice"].enc_cert()).unwrap();
    alice.list(&p, &[]).await.unwrap();
    let v = alice.seal(&p, "/a", &"a".repeat(MIB)).await;

    // Short answers.
    let mut lazy = greeted(&alice, socket(&alice), std::process::id()).await;
    let (typ, body) = Ask::MayRead(p.clone()).encode();
    let asks = async {
        for n in 1..1_000_000u32 {
            if lazy.write_all(&wire::record(typ, n, &body)).await.is_err() {
                return n;
            }
        }
        panic!("it goes on for ever");
    };
    let asked = tokio::time::timeout(Duration::from_secs(60), asks).await;
    assert!(asked.unwrap() < 100_000);

    // Long ones, over many sessions.
    let ask = Ask::Value {
        of: p.clone(),
        version: v.clone(),
        fetch: false,
    };
    let (typ, body) = ask.encode();
    let mut sessions = Vec::new();
    for _ in 0..8 {
        let mut s = greeted(&alice, socket(&alice), std::process::id()).await;
        for n in 1..=4 {
            s.write_all(&wire::record(typ, n, &body)).await.unwrap();
        }
        sessions.push(s);
    }
    let parts = Arc::clone(alice.service.parts());
    let (ours, theirs) = UnixStream::pair().unwrap();
    let other = std::os::unix::process::parent_id();
    tokio::spawn(Arc::clone(&parts).attend_to(theirs, Comes::With(Peer::new(Some(other)))));
    let mut other = greeted(&alice, ours, other).await;
    for n in 1..=100 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let taken = parts.budgets.taken(&Of::Process(std::process::id()));
        assert!(
            (2 * MIB as u64..=4 * MIB as u64).contains(&taken),
            "{taken}"
        );
        let ask = wire::record(typ, n, &body);
        other.write_all(&ask).await.unwrap();
        let mut got = 0;
        loop {
            let part = next_of(&mut other).await;
            got += part.body.len();
            if part.typ == wire::PART && part.body.is_empty() {
                break;
            }
        }
        assert!(got > MIB);
    }
    // Each is given up 10 s after it got its room, and in the end all of that is free again.
    let me = Of::Process(std::process::id());
    until(100, async || parts.budgets.taken(&me) == 0).await;
}

/// cl17: a stream over the program's own channels, asked for before the service ended, gives
/// what it had, says that it ended, and ends; one asked for anew gives everything.
#[tokio::test(start_paused = true)]
async fn cl17_live_channels_end_with_the_service() {
    let w = World::new().await;
    let alice = w.device("alice", "admin/laptop", EVERYBODY).await;
    let p = alice.create("notes", &[]).await.unwrap();
    alice.put(&p, "/a", &[], "one").await.unwrap();
    let all = || Select::Prefix(Name::root());
    let channels = async |d: &Dev, core: &Arc<RemoteCore>| {
        let agent = d.kept.agent();
        let conn = agent.connection().await.unwrap();
        core.channels(agent.signer(), conn, clock).await.unwrap()
    };
    let value = |got: Option<Result<Got, Notice>>| match got {
        Some(Ok(Got::Kept(k))) => k.value.unwrap(),
        got => panic!("{got:?}"),
    };
    let first = remote(&alice, None).await;
    let live = channels(&alice, &first).await;
    let mut read = live.at(&p).get(all()).await.unwrap();
    assert_eq!(value(read.next().await), "one");
    alice.put(&p, "/b", &[], "two").await.unwrap();
    let next = tokio::time::timeout(Duration::from_secs(5), read.next()).await;
    assert_eq!(value(next.unwrap()), "two");

    let begun = live.at(&p).get(all()).await.unwrap();
    let kept = alice.killed().await;
    let ends = async |mut of: ndn_channel::Items| {
        let mut had = Vec::new();
        loop {
            match of.next().await.unwrap() {
                Ok(Got::Kept(k)) => had.push(k),
                Err(Notice::KeptEnded { why }) => {
                    assert!(is(&why, NextStep::RetryLater, 134), "{why}");
                    break;
                }
                Err(Notice::SenderEnded { .. }) => {}
                other => panic!("{other:?}"),
            }
        }
        assert!(of.next().await.is_none());
        had.len()
    };
    let both = async { (ends(read).await, ends(begun).await) };
    let both = tokio::time::timeout(Duration::from_secs(1), both).await;
    assert_eq!(both.unwrap().0, 0);
    let again: Result<_, Refused> = live.at(&p).get(all()).await;
    assert!(is(&again.unwrap_err(), NextStep::RetryLater, 134));
    drop(live);

    let alice = kept.open().await.unwrap();
    let second = remote(&alice, Some(&first)).await;
    let live = channels(&alice, &second).await;
    let mut read = live.at(&p).get(all()).await.unwrap();
    let mut had = [value(read.next().await), value(read.next().await)];
    had.sort();
    assert_eq!(had, ["one", "two"]);
}

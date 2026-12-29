//! ta2–ta4 (`docs/specs/join.md`, Tests). ta1, the table beside the device's own codes and
//! joins, is `ndn-join`'s.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use ndn_packet::{Name, NameComponent, tlv_type};
use ndn_refusal::{NextStep, Reason, Refused};

use super::*;

const PERSON: &str = "/alice";
const DEVICE: &str = "/alice/admin/laptop";
const START: u64 = 1_000;

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

fn set(of: &[&str]) -> BTreeSet<Name> {
    of.iter().map(|x| n(x)).collect()
}

fn collection(id: &str) -> Collection {
    Collection {
        folder: n(&format!("/alice/32=pol/{id}")),
        owner: n("/alice"),
        list: n(&format!("/alice/32=acl/{id}")),
        keys: n(&format!("/alice/32=key/{id}")),
        group: n(&format!("/alice/32=sync/{id}")),
        writers: set(&["/alice", "/bob"]),
        removed: set(&["/dave"]),
        readers: set(&["/carol"]),
        doubted: BTreeSet::new(),
        write: true,
        inviter: Some((n("/alice/member/tablet"), [4; 32])),
    }
}

fn folder(id: &str) -> Name {
    collection(id).folder
}

fn version(writer: &str, vd: [u8; 32]) -> Name {
    n(&format!("{writer}/32=obj/x")).append_component(NameComponent::new(
        tlv_type::VERSION_DIGEST,
        Bytes::copy_from_slice(&vd),
    ))
}

fn piece(writer: &str, payload: [u8; 32]) -> Name {
    n(&format!("{writer}/32=obj/x/32=piece")).append(payload)
}

fn half(of: [u8; 32]) -> Mark {
    of[..16].try_into().unwrap()
}

fn known(id: &str, marks: &[Mark]) -> LinkChange {
    LinkChange::Known {
        folder: folder(id),
        marks: marks.to_vec(),
    }
}

fn grant(key: u8, id: &str) -> LinkChange {
    LinkChange::Entry(Entry::Grant(Grant {
        key: [key; 32],
        person: n("/bob"),
        folder: folder(id),
        write: true,
    }))
}

fn gone(key: u8, id: &str) -> Entry {
    Entry::Revoke {
        key: [key; 32],
        folder: folder(id),
    }
}

fn departure(until_ms: u64) -> Departure {
    Departure {
        key: [2; 32],
        person: n("/bob"),
        folder: folder("photos"),
        version: folder("photos").append_component(NameComponent::new(
            tlv_type::VERSION_DIGEST,
            Bytes::from_static(&[7; 32]),
        )),
        payload: Some([6; 32]),
        until_ms,
    }
}

fn routes() -> Routes {
    Routes {
        joined: vec![InviterRoutes {
            inviter: [4; 32],
            owner: n("/erin"),
            owned: vec![n("/erin"), n("/erin/32=sync")],
            persons: vec![n("/frank")],
        }],
        own: vec![n("/bob"), n("/carol")],
    }
}

/// A table and who tells it.
struct Told {
    table: Table,
    next: u64,
}

impl Told {
    fn new() -> Told {
        Told::at(|| START)
    }

    fn at(clock: fn() -> u64) -> Told {
        let sink: Sink = Box::new(|_, _, _| Box::pin(async { Ok(()) }));
        Told {
            table: Table::new(n(DEVICE), n(PERSON), clock, sink),
            next: 1,
        }
    }

    fn tell(&mut self, changes: &[LinkChange]) -> Result<Vec<Entry>, Refused> {
        let mut out = Vec::new();
        for c in encode(self.next, changes) {
            self.next += 1;
            out.extend(self.table.apply(&c)?);
        }
        Ok(out)
    }

    /// One with a collection, a value of it, a grant, the routes and an open code.
    fn full() -> Told {
        let mut t = Told::new();
        t.tell(&[
            LinkChange::Reset,
            LinkChange::Collection(collection("photos")),
            known("photos", &[half([1; 32])]),
            LinkChange::Routes(routes()),
            LinkChange::OpenUntil(START + 1),
            grant(2, "photos"),
        ])
        .unwrap();
        t
    }
}

fn is(r: &Result<Vec<Entry>, Refused>, class: NextStep, no: u8) -> bool {
    r.as_ref()
        .is_err_and(|e| e.reason == Reason::new(class, no) && !e.why.is_empty())
}

fn carries_nothing(t: &Table) -> bool {
    let ask = n(DEVICE)
        .append_component(NameComponent::keyword(Bytes::from_static(b"intro")))
        .append_component(NameComponent::new(
            tlv_type::PARAMETERS_SHA256,
            Bytes::from_static(&[8; 32]),
        ));
    let f = folder("photos");
    let context = n("/bob/32=trust-context/v=1");
    !t.open()
        && !t.carries(&ask)
        && !t.grant_carries(&f, &context)
        && !t.peer_may_ask(&f, &version("/bob", [1; 32]))
        && !t.peer_may_answer(&f, &n("/bob"), &context)
        && !t.departure_carries(&departure(0).version, &n("/alice/32=trust-context/v=1"))
        && t.collection(&f).is_none()
}

/// A value is asked for by its mark, and only where it was told.
#[test]
fn ta2_known_is_each_folder_s_own() {
    let mut t = Told::full();
    t.tell(&[LinkChange::Collection(collection("notes"))])
        .unwrap();
    let (photos, notes) = (folder("photos"), folder("notes"));
    let v = version("/bob", [1; 32]);
    assert!(t.table.peer_may_ask(&photos, &v));
    let whole = v.clone().append_implicit_digest([9; 32]);
    assert!(t.table.peer_may_ask(&photos, &whole));
    assert!(!t.table.peer_may_ask(&notes, &v), "another folder's");
    assert!(t.table.grant_carries(&notes, &v), "asked from here");

    // The payload of a value in pieces, by either kind of piece and by no prefix.
    let of = piece("/bob", [3; 32]);
    let node = of
        .clone()
        .append_component(NameComponent::keyword(Bytes::from_static(b"manifest")))
        .append_segment(0);
    let chunk = of.clone().append_segment(1);
    assert!(!t.table.peer_may_ask(&photos, &chunk));
    t.tell(&[known("photos", &[half([3; 32])])]).unwrap();
    assert!(t.table.peer_may_ask(&photos, &chunk));
    assert!(t.table.peer_may_ask(&photos, &node));
    for x in [of.clone(), of.append("x"), n("/bob/32=obj/x")] {
        assert!(!t.table.peer_may_ask(&photos, &x), "{x}");
    }
    // A writer's alone, whatever the mark.
    assert!(!t.table.peer_may_ask(&photos, &version("/carol", [1; 32])));

    // Who is in changes; what is known stays, until the collection goes.
    let mut fewer = collection("photos");
    fewer.writers.remove(&n("/bob"));
    t.tell(&[LinkChange::Collection(fewer)]).unwrap();
    assert!(!t.table.peer_may_ask(&photos, &v), "of no writer now");
    t.tell(&[LinkChange::Collection(collection("photos"))])
        .unwrap();
    assert!(t.table.peer_may_ask(&photos, &v));
    t.tell(&[LinkChange::Gone(photos.clone())]).unwrap();
    t.tell(&[LinkChange::Collection(collection("photos"))])
        .unwrap();
    assert!(!t.table.peer_may_ask(&photos, &v));
}

/// Whatever isn't told whole and in order leaves a table that carries nothing, until it is told
/// everything again.
#[test]
fn ta3_a_gap_closes_everything_until_a_reset() {
    let fix = NextStep::FixRequest;
    let mut t = Told::new();
    let r = t.tell(&[LinkChange::OpenUntil(START + 1)]);
    assert!(is(&r, fix, 224), "nothing before a reset: {r:?}");

    let mut t = Told::full();
    assert!(!carries_nothing(&t.table));
    let ticks = t.table.changes();
    t.next += 1;
    assert!(is(&t.tell(&[LinkChange::OpenUntil(START + 1)]), fix, 224));
    assert!(carries_nothing(&t.table));
    assert!(ticks.has_changed().unwrap());
    // Nobody is cut off for it.
    assert_eq!(t.table.routes(), routes());
    let r = t.tell(&[LinkChange::OpenUntil(START + 1)]);
    assert!(is(&r, fix, 224), "the next one in order is no better");
    assert!(carries_nothing(&t.table));
    // The same number twice.
    let mut t = Told::full();
    t.next -= 1;
    assert!(is(&t.tell(&[LinkChange::OpenUntil(9)]), fix, 224));

    // Told anew, what isn't said again is taken back, after what is.
    let mut t = Told::full();
    t.tell(&[
        LinkChange::Collection(collection("notes")),
        grant(3, "notes"),
    ])
    .unwrap();
    t.table.end();
    assert!(carries_nothing(&t.table));
    t.next = 700;
    let told = departure(START + 5);
    let r = t.tell(&[
        LinkChange::Reset,
        LinkChange::Collection(collection("photos")),
        LinkChange::Entry(Entry::Departure(told.clone())),
        grant(3, "notes"),
        grant(5, "photos"),
    ]);
    let entries = r.unwrap();
    assert_eq!(entries[0], Entry::Departure(told));
    assert_eq!(entries[3..], [gone(2, "photos")]);
    assert_eq!(t.table.routes(), Routes::default());
    let v = version("/bob", [1; 32]);
    assert!(
        !t.table.peer_may_ask(&folder("photos"), &v),
        "not known yet"
    );
    t.tell(&[known("photos", &[half([1; 32])])]).unwrap();
    assert!(t.table.peer_may_ask(&folder("photos"), &v));

    // One that grants and is refused granted nothing, and revoked nothing.
    let mut t = Told::full();
    let bad = [
        LinkChange::Entry(gone(2, "photos")),
        known("nowhere", &[[0; 16]]),
    ];
    assert!(is(&t.tell(&bad), fix, 225), "of a folder never told");
    assert!(carries_nothing(&t.table));
    let r = t.tell(&[LinkChange::Reset]).unwrap();
    assert_eq!(r, [gone(2, "photos")]);
    let r = t.tell(&[LinkChange::OpenUntil(5), LinkChange::Reset]);
    assert!(is(&r, fix, 225), "a reset in the middle: {r:?}");
}

/// Changes too many for one command come in several, and hold all at once.
#[test]
fn ta3_what_is_told_in_parts_holds_at_the_last() {
    let mut big = collection("photos");
    big.writers
        .extend((0..3_000).map(|i| n(&format!("/user/{i:040}"))));
    let all = [
        LinkChange::Reset,
        LinkChange::Collection(big.clone()),
        grant(2, "photos"),
    ];
    let t = Told::full();
    let parts = encode(t.next, &all);
    assert!(parts.len() > 2, "{}", parts.len());
    assert!(parts.iter().all(|p| p.len() <= 60_000));
    let (last, first) = parts.split_last().unwrap();
    for p in first {
        assert_eq!(t.table.apply(p), Ok(Vec::new()));
    }
    let f = folder("photos");
    assert_eq!(t.table.collection(&f), Some(collection("photos")));
    t.table.apply(last).unwrap();
    assert_eq!(t.table.collection(&f), Some(big));

    // Given up in the middle, and begun again.
    let mut t = Told::full();
    t.table.apply(&parts[0]).unwrap();
    t.next = 90;
    t.tell(&all).unwrap();
    // One is missing in the middle.
    let mut t = Told::full();
    t.table.apply(&parts[0]).unwrap();
    assert!(is(&t.table.apply(&parts[2]), NextStep::FixRequest, 224));
    assert!(carries_nothing(&t.table));
    t.next = 1;
    t.tell(&all).unwrap();
}

/// Every change comes out as it went in, and a command with an octet changed is refused or
/// says something else, and is never a panic.
#[test]
fn ta3_the_commands_say_what_was_told() {
    let all = [
        LinkChange::Reset,
        LinkChange::Collection(collection("photos")),
        LinkChange::Collection(Collection {
            write: false,
            inviter: None,
            readers: BTreeSet::new(),
            ..collection("notes")
        }),
        known("photos", &[[1; 16], [2; 16]]),
        LinkChange::Gone(folder("notes")),
        LinkChange::Routes(routes()),
        LinkChange::OpenUntil(u64::MAX),
        grant(2, "photos"),
        LinkChange::Entry(gone(3, "photos")),
        LinkChange::Entry(Entry::Departure(departure(77))),
        LinkChange::Entry(Entry::Departure(Departure {
            payload: None,
            ..departure(78)
        })),
    ];
    let [command] = &encode(1, &all)[..] else {
        panic!("it fits in one");
    };
    let part = wire::command(command).unwrap();
    assert_eq!(wire::changes(part.octets).unwrap(), all);
    for at in 0..command.len() {
        let mut bent = command.to_vec();
        bent[at] ^= 0x55;
        let t = Told::full();
        t.table.end();
        if t.table.apply(&bent.into()).is_err() {
            assert!(carries_nothing(&t.table), "octet {at}");
        }
        // Without its last field it is the first part of more.
        let part = t.table.apply(&command.slice(..at));
        assert_eq!(part.is_ok(), at == command.len() - 2, "cut at {at}");
    }
    // An even field is passed over, an odd one is not.
    for (typ, passes) in [(0xF0u8, true), (0xF1, false)] {
        for body in [
            [&[0x91, 0][..], &[typ, 1, 9]].concat(),
            [
                &[0x91, 0][..],
                &[0x9B, 13, 0xBD, 8, 0, 0, 0, 0, 0, 0, 0, 9, typ, 1, 9],
            ]
            .concat(),
        ] {
            let t = Told::new();
            let r = t.table.apply(&wire::part(1, true, &body));
            assert_eq!(r.is_ok(), passes, "{typ:#x} {r:?}");
            assert!(passes || is(&r, NextStep::Upgrade, 224));
        }
    }
    // Names that aren't the owner's.
    for bad in [
        Collection {
            group: n("/erin/32=sync/photos"),
            ..collection("photos")
        },
        Collection {
            list: n("/alice"),
            ..collection("photos")
        },
        Collection {
            folder: n("/alice/32=obj/photos"),
            ..collection("photos")
        },
    ] {
        let r = Told::new().tell(&[LinkChange::Reset, LinkChange::Collection(bad)]);
        assert!(is(&r, NextStep::FixRequest, 225), "{r:?}");
    }
}

static NOW: AtomicU64 = AtomicU64::new(START);

/// Strangers and those let go, each until their time.
#[tokio::test]
async fn ta3_strangers_and_departures_end_by_the_clock() {
    let mut t = Told::at(|| NOW.load(Ordering::Relaxed));
    let d = departure(START + 20);
    t.tell(&[
        LinkChange::Reset,
        LinkChange::Collection(collection("photos")),
        LinkChange::OpenUntil(START + 10),
        LinkChange::Entry(Entry::Departure(d.clone())),
    ])
    .unwrap();
    let of = |payload: [u8; 32]| {
        let pieces = d
            .folder
            .clone()
            .append_component(NameComponent::keyword(Bytes::from_static(b"piece")));
        pieces.append(payload).append_segment(0)
    };
    let owner = n("/alice/32=trust-context/v=1");
    let carries = |name: &Name| t.table.departure_carries(&d.version, name);
    assert!(t.table.open());
    assert!(carries(&d.version) && carries(&owner) && carries(&of([6; 32])));
    assert!(!carries(&of([5; 32])) && !carries(&n("/bob/KEY/1")));
    let other = folder("notes").append_component(d.version.components().last().unwrap().clone());
    assert!(!t.table.departure_carries(&other, &other), "never told of");
    NOW.store(START + 10, Ordering::Relaxed);
    assert!(!t.table.open());
    assert!(carries(&d.version));
    NOW.store(START + 20, Ordering::Relaxed);
    assert!(!carries(&d.version));

    // What a peer tells goes to whoever keeps the collection, and to nobody without one.
    let (from, v) = (n("/alice/member/tablet"), d.version.clone());
    t.table.take_departure(&from, &d.folder, &v).await.unwrap();
    t.table.end();
    let r = t.table.take_departure(&from, &d.folder, &v).await;
    assert_eq!(
        r.unwrap_err().reason,
        Reason::new(NextStep::RetryLater, 224)
    );
}

/// The devices of whoever shares a collection with this person may link for it, if one of the two owns it.
#[test]
fn wy4_a_person_shares_what_one_of_the_two_owns() {
    let mut t = Told::full();
    let of = |t: &Told, x: &str| -> Vec<(Name, bool)> {
        let all = t.table.shared_with(&n(x));
        all.iter().map(|s| (s.folder.clone(), s.writes)).collect()
    };
    assert_eq!(of(&t, "/bob"), [(folder("photos"), true)]);
    assert_eq!(of(&t, "/carol"), [(folder("photos"), false)]);
    for x in ["/dave", "/erin", PERSON, "/"] {
        assert_eq!(of(&t, x), [], "{x}");
    }
    // Erin's, which this person joined with Bob: her devices, and not Bob's.
    let erins = |readers: &[&str], removed: &[&str]| Collection {
        folder: n("/erin/32=pol/trip"),
        owner: n("/erin"),
        list: n("/erin/32=acl/trip"),
        keys: n("/erin/32=key/trip"),
        group: n("/erin/32=sync/trip"),
        writers: set(&["/erin", "/bob"]),
        removed: set(removed),
        readers: set(readers),
        doubted: BTreeSet::new(),
        write: false,
        inviter: None,
    };
    let bobs = t.table.shared_with(&n("/bob"));
    t.tell(&[LinkChange::Collection(erins(&[PERSON], &[]))])
        .unwrap();
    assert_eq!(of(&t, "/erin"), [(n("/erin/32=pol/trip"), true)]);
    let again = t.table.shared_with(&n("/bob"));
    assert!(std::sync::Arc::ptr_eq(&bobs, &again), "nothing new of his");
    // While this person isn't in, or was let go, she shares nothing.
    for (readers, removed) in [(&[][..], &[][..]), (&[PERSON], &[PERSON])] {
        t.tell(&[LinkChange::Collection(erins(readers, removed))])
            .unwrap();
        assert_eq!(of(&t, "/erin"), []);
    }

    // Of whom only one of two lists says that she reads, and who writes besides.
    let doubted = Collection {
        doubted: set(&["/carol", "/bob"]),
        ..collection("photos")
    };
    t.tell(&[LinkChange::Collection(doubted.clone())]).unwrap();
    assert_eq!(t.table.collection(&folder("photos")), Some(doubted));
    assert_eq!(of(&t, "/carol"), []);
    assert_eq!(of(&t, "/bob").len(), 1);

    // Nobody is cut off while the table is told anew; then only what is told counts.
    t.table.end();
    assert_eq!(of(&t, "/bob").len(), 1);
    t.tell(&[LinkChange::Reset]).unwrap();
    assert_eq!(of(&t, "/bob"), []);
}

/// 100,000 values: one more is told by itself, and a look takes no longer.
#[test]
fn ta4_many_values_without_a_scan() {
    const MANY: u32 = 100_000;
    let digest = |i: u32| {
        let mut d = [0; 32];
        d[..4].copy_from_slice(&i.to_be_bytes());
        d
    };
    let mut few = Told::full();
    let mut many = Told::full();
    let marks: Vec<Mark> = (0..MANY).map(|i| half(digest(i))).collect();
    many.tell(&[known("photos", &marks)]).unwrap();
    let f = folder("photos");
    for i in [0, MANY / 2, MANY - 1] {
        assert!(many.table.peer_may_ask(&f, &version("/bob", digest(i))));
    }
    assert!(!many.table.peer_may_ask(&f, &version("/bob", digest(MANY))));

    let took = |t: &mut Told| {
        let began = std::time::Instant::now();
        for i in 0..2_000 {
            let new = digest(MANY + i);
            t.tell(&[known("photos", &[half(new)])]).unwrap();
            assert!(t.table.peer_may_ask(&f, &version("/bob", new)));
        }
        began.elapsed()
    };
    // The best of some, side by side: this machine does other things too.
    let best = |t: &mut Told| (0..5).map(|_| took(t)).min().unwrap();
    let (short, long) = (best(&mut few), best(&mut many));
    assert!(long < short * 10, "{short:?} with one, {long:?} with many");
}

/// Links look while it is told: none sees half of a change.
#[test]
fn ta4_a_look_sees_all_of_a_change_or_none() {
    let Told { table, mut next } = Told::full();
    let a = collection("photos");
    let b = Collection {
        writers: set(&["/alice"]),
        readers: set(&["/bob"]),
        ..collection("photos")
    };
    std::thread::scope(|s| {
        s.spawn(|| {
            for _ in 0..20_000 {
                let c = table.collection(&folder("photos")).unwrap();
                assert!(c == a || c == b);
            }
        });
        for i in 0..500 {
            let of = if i % 2 == 0 { &b } else { &a };
            for c in encode(next, &[LinkChange::Collection(of.clone())]) {
                next += 1;
                table.apply(&c).unwrap();
            }
        }
    });
}

//! The records, and what a [`RemoteCore`] does when the other side doesn't answer or ends.

use std::collections::BTreeSet;
use std::fmt::Debug;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures::StreamExt;
use ndn_channel::{Core as _, Found, Message, Notice as Told, Object, Parties, Standing};
use ndn_object::VersionName;
use ndn_packet::fields::FieldError;
use ndn_packet::{Name, NameComponent};
use ndn_policy::{Changed, PolicyId, Signer};
use ndn_refusal::{NextStep, Reason, Refused};
use tokio::io::{AsyncWriteExt, DuplexStream};

use crate::wire::{self, Ask, Hello, Item, Load, Mine, Push, Secret, Welcome};
use crate::{
    Alert, Board, Cause, Code, CodeEntry, CodeState, Connecting, Data, Got, KeepSyncing, Kept,
    LetGo, Lost, Members, Mode, Notice, Offer, Options, RemoteCore, Role, Select, Session, Sharing,
    Socket, Split, What,
};

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

fn policy() -> PolicyId {
    PolicyId {
        owner: n("/alice"),
        pid: Name::root().append([7; 16]).append("notes"),
    }
}

fn version(i: u8) -> VersionName {
    let object = NameComponent::keyword(Bytes::from_static(b"obj"));
    let name = n("/bob").append_component(object).append([i; 16]);
    let digest = NameComponent::new(162, Bytes::from(vec![i; 32]));
    VersionName::parse(name.append_component(digest)).unwrap()
}

fn signer() -> Signer {
    Signer {
        key: n("/bob/member/phone/KEY/1"),
        key_digest: [3; 32],
        device: n("/bob/member/phone"),
        person: n("/bob"),
    }
}

fn no(n: u8) -> Refused {
    Refused {
        reason: Reason::new(NextStep::AskOwner, n),
        why: "because, änd".into(),
        retry_after_ms: Some(70_000),
    }
}

fn standing() -> Standing {
    Standing {
        version: version(1),
        by: n("/bob"),
        device: n("/bob/member/phone"),
        said_again_by: Some(n("/alice/admin/laptop")),
        heads: vec![version(1), version(2)],
        omitted: 3,
    }
}

fn mine() -> Mine {
    Mine {
        signer: signer(),
        until: Ok(9),
        chain: vec![Bytes::from_static(b"cert"), Bytes::from_static(b"issuer")],
    }
}

/// `whole` reads as `value`; cut or with an octet changed it reads as something else or not at
/// all, and a field nobody knows is refused if odd and passed over if even.
fn holds<T: Debug + PartialEq>(
    value: &T,
    whole: &Bytes,
    decode: impl Fn(&Bytes) -> Result<T, FieldError>,
) {
    assert_eq!(decode(whole).as_ref(), Ok(value));
    for cut in 0..whole.len() {
        assert_ne!(
            decode(&whole.slice(..cut)).as_ref(),
            Ok(value),
            "cut at {cut}"
        );
    }
    for i in 0..whole.len() {
        let mut other = whole.to_vec();
        other[i] ^= 1;
        assert_ne!(decode(&other.into()).as_ref(), Ok(value), "changed at {i}");
    }
    let with = |typ: u8| Bytes::from([&whole[..], &[typ, 0]].concat());
    assert_eq!(decode(&with(0xE0)).as_ref(), Ok(value));
    // An error, but for what can be told as newer: cl20.
    assert_ne!(decode(&with(0xE1)).as_ref(), Ok(value));
}

#[test]
fn every_record_reads_as_it_was_written() {
    let asks = [
        Ask::Parties(policy()),
        Ask::MayRead(policy()),
        Ask::Authenticate {
            packet: Bytes::from_static(b"packet"),
            carried: vec![Bytes::from_static(b"one"), Bytes::from_static(b"two")],
        },
        Ask::Objects {
            of: policy(),
            oids: None,
        },
        Ask::Objects {
            of: policy(),
            oids: Some(vec![n("/a"), n("/b")]),
        },
        Ask::Objects {
            of: policy(),
            oids: Some(Vec::new()),
        },
        Ask::Together {
            of: policy(),
            oids: vec![n("/a")],
        },
        Ask::Value {
            of: policy(),
            version: version(1),
            fetch: true,
        },
    ];
    for ask in asks {
        let (typ, body) = ask.encode();
        holds(&ask, &body, |b| Ask::decode(typ, b));
    }
    let pushes = [
        Push::Epoch(policy(), 7),
        Push::Changed(Changed::These(vec![
            (policy(), n("/a")),
            (policy(), n("/b")),
        ])),
        Push::Stands {
            digest: [1; 32],
            until: Some(Ok(5)),
        },
        Push::Stands {
            digest: [1; 32],
            until: Some(Err(no(3))),
        },
        Push::Mine(mine()),
    ];
    for push in pushes {
        let record = push.encode();
        holds(&push, &record.slice(9..), |b| Push::decode(record[4], b));
    }
    for push in [
        Push::Changed(Changed::All),
        Push::Stands {
            digest: [1; 32],
            until: None,
        },
    ] {
        let record = push.encode();
        assert_eq!(Push::decode(record[4], &record.slice(9..)), Ok(push));
    }
    holds(&no(9), &wire::encode_refused(&no(9)), wire::decode_refused);
    let known = (signer(), Err(no(1)));
    holds(
        &known,
        &wire::encode_known(&known.0, &known.1),
        wire::decode_known,
    );
    let parties = Parties {
        writers: BTreeSet::from([n("/alice"), n("/bob")]),
        readers: BTreeSet::from([n("/carol")]),
    };
    let of = (parties, 12);
    holds(
        &of,
        &wire::encode_parties(&of.0, of.1),
        wire::decode_parties,
    );
    let stands = Some(standing());
    holds(
        &stands,
        &wire::encode_standing(stands.as_ref()),
        wire::decode_standing,
    );
    assert_eq!(
        wire::decode_standing(&wire::encode_standing(None)),
        Ok(None)
    );
    let found = Some(Found {
        objects: vec![Object {
            oid: n("/a"),
            path: n("/notes/one"),
            stands: Arc::new(standing()),
            removed: true,
        }],
        later: vec![n("/b")],
    });
    holds(
        &found,
        &wire::encode_found(found.as_ref()),
        wire::decode_found,
    );
    for found in [None, Some(Found::default())] {
        assert_eq!(
            wire::decode_found(&wire::encode_found(found.as_ref())),
            Ok(found)
        );
    }
    for done in [
        Load::Whole(Bytes::from_static(b"x")),
        Load::InParts(1 << 30),
    ] {
        holds(&done, &done.encode(), Load::decode);
    }
}

#[test]
fn every_request_of_an_app_reads_as_it_was_written() {
    let (of, path) = (policy(), n("/a/b"));
    let puts = |again, value| Ask::Put {
        of: of.clone(),
        path: path.clone(),
        id: [1; 16],
        again,
        value,
    };
    let few = || Load::Whole(Bytes::from_static(b"x"));
    let asks = [
        Ask::Create {
            root: [4; 16],
            sharing: Sharing::Shared,
        },
        Ask::Join(Secret("a code".into())),
        Ask::Open(of.clone()),
        puts(true, few()),
        puts(false, Load::InParts(300_000)),
        Ask::Read {
            of: of.clone(),
            path: path.clone(),
        },
        Ask::Members(of.clone()),
        Ask::LetGo {
            of: of.clone(),
            person: n("/bob"),
            seen: Some(version(1).name().clone()),
            agreed: Some(Lost([2; 32])),
        },
        Ask::Invite {
            of: of.clone(),
            offer: Offer {
                role: Role::Read,
                valid_for: Duration::from_millis(77_001),
                readmit: Some(n("/bob")),
            },
        },
        Ask::Codes(of.clone()),
        Ask::CloseCode {
            of: of.clone(),
            id: [3; 16],
        },
        Ask::Split(of.clone()),
        Ask::Leave(of.clone()),
        Ask::Settle {
            of: of.clone(),
            people: vec![n("/bob"), n("/carol")],
        },
        Ask::KeepSyncing(Some(false)),
        Ask::Emit {
            of: of.clone(),
            path: path.clone(),
            mode: Mode::Window(7),
            message: few(),
        },
        Ask::Get {
            of: of.clone(),
            what: Select::Prefix(path.clone()),
        },
    ];
    for ask in asks {
        let (typ, body) = ask.encode();
        holds(&ask, &body, |b| Ask::decode(typ, b));
        assert!(!format!("{ask:?}").contains("a code"));
    }
    for ask in [Ask::Collections, Ask::KeepSyncing(None)] {
        let (typ, body) = ask.encode();
        assert_eq!(Ask::decode(typ, &body), Ok(ask));
    }
    let alert = |what| {
        let why = "why".into();
        Push::Alert(Alert { what, why })
    };
    let device = n("/bob/d");
    for push in [
        Push::Ended(of.clone(), no(1)),
        Push::Needs(of),
        alert(What::Copied { device }),
        alert(What::Lost { key: n("/bob/k") }),
        alert(What::Restored),
        alert(What::Odd),
        alert(What::DiskLow),
        alert(What::Unrecorded),
        alert(What::SharedComing),
        alert(What::SharedKept { collections: 3 }),
        alert(What::SharedMissing {
            collections: vec![n("/bob/a"), n("/bob/b")],
            things: 7,
        }),
        alert(What::TooOldToGive {
            collections: vec![n("/bob/a"), n("/bob/b")],
        }),
        alert(What::NoWay {
            collection: n("/bob/32=pol/x"),
            owner: n("/bob"),
        }),
        alert(What::UnknownMember {
            collection: n("/alice/32=pol/x"),
            person: n("/bob"),
        }),
    ] {
        let record = push.encode();
        holds(&push, &record.slice(9..), |b| Push::decode(record[4], b));
    }
}

#[test]
fn every_answer_to_an_app_reads_as_it_was_written() {
    let (of, path) = (policy(), n("/a/b"));
    let kept = Kept {
        path: path.clone(),
        value: Some(Bytes::from_static(b"v")),
        version: Some(version(1)),
        by: n("/bob"),
        device: n("/bob/member/phone"),
        said_again_by: Some(n("/alice/admin/laptop")),
        heads: vec![version(1), version(2)],
        omitted: 3,
    };
    let read = [&wire::encode_read(&standing(), 1)[..], b"v"].concat();
    let decode = |b: &Bytes| wire::decode_read(b, &path);
    holds(&Some(kept.clone()), &read.into(), decode);
    assert_eq!(decode(&Bytes::new()), Ok(None));
    let gone = Kept {
        path: path.clone(),
        value: None,
        version: None,
        by: Name::root(),
        device: Name::root(),
        said_again_by: None,
        heads: Vec::new(),
        omitted: 0,
    };
    let message = Message {
        path: path.clone(),
        bytes: Bytes::new(),
        by: n("/bob"),
        device: n("/bob/member/phone"),
        channel: 9,
        seq: 10,
    };
    let device = n("/bob/d");
    let items = [
        Item::Kept(kept.clone()),
        Item::Kept(Kept {
            value: None,
            ..kept
        }),
        Item::Kept(gone),
        Item::Live {
            message: message.clone(),
            load: Load::Whole(Bytes::from_static(b"m")),
        },
        Item::Live {
            message,
            load: Load::InParts(1 << 20),
        },
        Item::Begun,
        Item::Notice(Told::Lagged { missed: 5 }),
        Item::Notice(Told::Retracted {
            device: device.clone(),
            channel: 1,
            from: 2,
            to: 3,
        }),
        Item::Notice(Told::SenderEnded { device, why: no(2) }),
        Item::Notice(Told::KeptEnded { why: no(3) }),
    ];
    for item in items {
        holds(&item, &item.encode(), Item::decode);
    }

    let members = Members {
        owner: n("/alice"),
        writers: vec![n("/alice"), n("/bob")],
        readers: vec![n("/carol")],
        settled: true,
        version: version(1).name().clone(),
        heard: Some(1_700_000_000_000),
    };
    let whole = wire::encode_members(&members);
    holds(&members, &whole, wire::decode_members);
    let lose = LetGo::WouldLose {
        lost: Lost([7; 32]),
        count: 9,
    };
    holds(&lose, &wire::encode_let_go(&lose), wire::decode_let_go);
    let done = wire::encode_let_go(&LetGo::Done);
    assert_eq!(wire::decode_let_go(&done), Ok(LetGo::Done));
    let code = Code {
        text: "text".into(),
        id: [1; 16],
        until_ms: 5,
    };
    holds(&code, &wire::encode_code(&code), wire::decode_code);
    let entry = |state, waiting| CodeEntry {
        id: [1; 16],
        collection: of.clone(),
        role: Role::Write,
        until_ms: 5,
        state,
        waiting,
    };
    let used = CodeState::Used { person: n("/bob") };
    let states = [
        (CodeState::Open, Some(no(1))),
        (used, None),
        (CodeState::Expired, None),
        (CodeState::Closed, None),
    ];
    for (state, waiting) in states {
        let codes = vec![entry(state, waiting)];
        holds(&codes, &wire::encode_codes(&codes), wire::decode_codes);
    }
    for syncing in [KeepSyncing::Ask, KeepSyncing::On, KeepSyncing::Off] {
        let whole = wire::encode_syncing(syncing);
        holds(&syncing, &whole, wire::decode_syncing);
    }
    let split = Some(Split {
        everywhere: vec![n("/alice")],
        apart: vec![n("/bob")],
        devices: vec![n("/alice/admin/laptop")],
    });
    let whole = wire::encode_split(split.as_ref());
    holds(&split, &whole, wire::decode_split);
    let none = wire::encode_split(None);
    assert_eq!(wire::decode_split(&none), Ok(None));
    let joined = (of.clone(), Role::Read, Sharing::Public);
    let whole = wire::encode_joined(&joined.0, joined.1, joined.2);
    holds(&joined, &whole, wire::decode_joined);
    let saved = Some(version(2));
    let whole = wire::encode_saved(saved.as_ref());
    holds(&saved, &whole, wire::decode_saved);
    let all = vec![of.clone(), of];
    let whole = wire::encode_collections(&all);
    holds(&all, &whole, wire::decode_collections);
    let welcome = Welcome {
        mine: mine(),
        sandboxed: true,
    };
    holds(&welcome, &welcome.encode(), Welcome::decode);
}

/// Of a greeting in another version nothing but the version is read.
#[test]
fn a_greeting_of_another_version_is_told_from_a_broken_one() {
    let mut hello = Hello {
        version: 2,
        pass: [1; 16],
        label: "notes".into(),
    };
    let read = Hello::decode(&hello.encode()).unwrap();
    assert_eq!((read.version, read.label.as_str()), (2, ""));
    hello.version = wire::VERSION;
    let read = Hello::decode(&hello.encode()).unwrap();
    assert_eq!((read.pass, read.label.as_str()), ([1; 16], "notes"));
    assert!(Hello::decode(&hello.encode().slice(..20)).is_err());
}

#[tokio::test]
async fn a_record_too_long_is_not_read() {
    let mut whole = &wire::record(7, 9, b"body")[..];
    let read = wire::read_record(&mut whole, wire::RECORD_MAX);
    let read = read.await.unwrap().unwrap();
    assert_eq!(
        (read.typ, read.request, &read.body[..]),
        (7, 9, &b"body"[..])
    );
    let next = wire::read_record(&mut whole, wire::RECORD_MAX).await;
    assert_eq!(next.unwrap(), None);
    for len in [0, 4, wire::RECORD_MAX as u32 + 1, u32::MAX] {
        let head = [&len.to_be_bytes()[..], &[7, 0, 0, 0, 9]].concat();
        let read = wire::read_record(&mut &head[..], wire::RECORD_MAX).await;
        assert!(read.is_err(), "{len}");
    }
}

async fn next_of(of: &mut (impl tokio::io::AsyncRead + Unpin)) -> wire::Record {
    let next = wire::read_record(of, wire::RECORD_MAX).await;
    next.unwrap().unwrap()
}

/// A core whose service is this case.
async fn scripted(before: Option<&RemoteCore>) -> (Arc<RemoteCore>, DuplexStream) {
    let (ours, mut theirs) = tokio::io::duplex(1 << 20);
    let greets = async {
        let hello = next_of(&mut theirs).await;
        assert_eq!(hello.typ, wire::HELLO);
        let welcome = Welcome {
            mine: mine(),
            sandboxed: false,
        };
        let welcome = wire::record(wire::WELCOME, 0, &welcome.encode());
        theirs.write_all(&welcome).await.unwrap();
        theirs
    };
    let connects = RemoteCore::connect(ours, [1; 16], "case", before, Board::new());
    let (core, theirs) = tokio::join!(connects, greets);
    (core.unwrap(), theirs)
}

fn ended<T: Debug>(got: Result<T, Refused>) {
    let e = got.unwrap_err();
    assert_eq!(e.reason, Reason::new(NextStep::RetryLater, 134), "{e}");
}

/// cl17: whatever waits when the socket ends is refused at once, and what comes later too. The
/// epochs move, so nothing is held for true by what was; the next core's lie above them.
#[tokio::test(start_paused = true)]
async fn cl17_every_read_ends_with_the_socket() {
    let (core, theirs) = scripted(None).await;
    let p = policy();
    let (epoch, mut moved) = (core.epoch_of(&p), core.moved());
    let (packet, v, oids) = (Bytes::from_static(b"packet"), version(1), [n("/a")]);
    let (service, asked) = tokio::io::split(theirs);
    let _asked = asked;
    let ends = async {
        tokio::time::sleep(Duration::from_secs(60)).await;
        drop((service, _asked));
        tokio::time::Instant::now()
    };
    let all = async {
        tokio::join!(
            async { ended(core.parties(&p).await) },
            async { ended(core.may_read(&p).await) },
            async { ended(core.authenticate(&packet, &[]).await) },
            async { ended(core.objects(&p, None).await) },
            async { ended(core.together(&p, &oids).await) },
            async { ended(core.value(&p, &v, true).await) },
            async { while moved.changed().await.is_ok() {} },
        )
    };
    let (at, _) = tokio::join!(ends, all);
    assert!(at.elapsed() < Duration::from_secs(1));
    let last = epoch();
    assert!(last > 0, "it moved");
    core.ended().await;
    ended(core.parties(&p).await);
    ended(core.value(&p, &v, false).await);
    ended(core.me());
    ended(core.stands(&signer()));
    assert!(core.moved().changed().await.is_err());

    let (next, _theirs) = scripted(Some(&core)).await;
    assert!(next.epoch_of(&p)() > last);
    let (third, _their) = scripted(Some(&next)).await;
    assert!(
        third.epoch_of(&p)() > next.epoch_of(&p)(),
        "also one nobody asked of"
    );
}

/// A program whose service is this case: each connection it makes comes out here.
struct Scripted(tokio::sync::mpsc::UnboundedSender<DuplexStream>);

impl Session for Scripted {
    fn connect(&self) -> Connecting<'_> {
        Box::pin(async {
            let (ours, theirs) = tokio::io::duplex(1 << 20);
            self.0.send(theirs).map_err(|_| no(50))?;
            Ok((Box::new(ours) as Box<dyn Socket>, [1; 16]))
        })
    }
}

/// What comes over a connection is taken in as the service does.
async fn greets(theirs: &mut DuplexStream) {
    assert_eq!(next_of(theirs).await.typ, wire::HELLO);
    let welcome = Welcome {
        mine: mine(),
        sandboxed: true,
    };
    let welcome = wire::record(wire::WELCOME, 0, &welcome.encode());
    theirs.write_all(&welcome).await.unwrap();
}

/// P7: a save is asked for with `again` only if the service may have had all of it: a long value
/// of which it had a part is a save like the first. Its octets are sent when there is room.
#[tokio::test(start_paused = true)]
async fn a_save_is_asked_for_again_as_what_it_is() {
    // More than is on the way at once.
    const LONG: usize = 3 << 20;
    let (tell, mut connects) = tokio::sync::mpsc::unbounded_channel();
    let service = async move {
        let mut asked = Vec::new();
        let put = |r: &wire::Record| match Ask::decode(r.typ, &r.body).unwrap() {
            Ask::Put { again, id, .. } => (again, id),
            other => panic!("{other:?}"),
        };
        let mut c = connects.recv().await.unwrap();
        greets(&mut c).await;
        let create = next_of(&mut c).await;
        let made = Load::Whole(wire::encode_collections(&[policy()])).encode();
        let made = wire::record(wire::DONE, create.request, &made);
        c.write_all(&made).await.unwrap();
        // A short one: heard, and it ends.
        asked.push(put(&next_of(&mut c).await));
        drop(c);
        let mut c = connects.recv().await.unwrap();
        greets(&mut c).await;
        let again = next_of(&mut c).await;
        asked.push(put(&again));
        let saved = Load::Whole(wire::encode_saved(Some(&version(1)))).encode();
        let saved = |request| wire::record(wire::DONE, request, &saved);
        c.write_all(&saved(again.request)).await.unwrap();
        // A long one: a part of it is heard, then it ends.
        let ask = next_of(&mut c).await;
        asked.push(put(&ask));
        let more = wire::encode_more(LONG as u64);
        let more = |request| wire::record(wire::MORE, request, &more);
        assert!(
            (tokio::time::timeout(Duration::from_secs(9), next_of(&mut c)).await).is_err(),
            "it waits for room"
        );
        c.write_all(&more(ask.request)).await.unwrap();
        assert_eq!(next_of(&mut c).await.body.len(), wire::PART_MAX);
        drop(c);
        let mut c = connects.recv().await.unwrap();
        greets(&mut c).await;
        let ask = next_of(&mut c).await;
        asked.push(put(&ask));
        c.write_all(&more(ask.request)).await.unwrap();
        let mut got = 0;
        loop {
            let part = next_of(&mut c).await;
            assert_eq!((part.typ, part.request), (wire::PART, ask.request));
            got += part.body.len();
            if part.body.is_empty() {
                break;
            }
        }
        assert_eq!(got, LONG);
        // All of it is heard, and it ends.
        drop(c);
        let mut c = connects.recv().await.unwrap();
        greets(&mut c).await;
        asked.push(put(&next_of(&mut c).await));
        drop(c);
        asked
    };
    let program = async {
        let session = Arc::new(Scripted(tell));
        let data = Data::open(session, Options::default()).await.unwrap();
        let c = data.create(Sharing::Shared).await.unwrap();
        let short = Bytes::from_static(b"x");
        assert_eq!(c.put(&n("/a"), short).await.unwrap(), version(1));
        let e = c.put(&n("/a"), Bytes::from(vec![1; LONG])).await;
        assert_eq!(
            e.unwrap_err().reason,
            Reason::new(NextStep::RetryLater, 196)
        );
    };
    let (asked, ()) = tokio::join!(service, program);
    let again: Vec<bool> = asked.iter().map(|a| a.0).collect();
    assert_eq!(again, [false, true, false, false, true]);
    let id = |i: usize| asked[i].1;
    assert!(id(0) == id(1) && id(2) == id(3) && id(3) == id(4));
    assert_ne!(id(1), id(2));
}

/// A long value a stream only names is asked for in its place; one that isn't here is asked for
/// of the others while the rest goes on, and not any more once something else stands there. The
/// service hears how much was taken.
#[tokio::test(start_paused = true)]
async fn a_stream_gives_a_long_value_in_its_place() {
    let (tell, mut connects) = tokio::sync::mpsc::unbounded_channel();
    let kept = |path: &str, i: u8, value: Option<&'static [u8]>| {
        Item::Kept(Kept {
            path: n(path),
            value: value.map(Bytes::from_static),
            version: Some(version(i)),
            by: n("/bob"),
            device: n("/bob/d"),
            said_again_by: None,
            heads: vec![version(i)],
            omitted: 0,
        })
    };
    let service = async move {
        let mut c: DuplexStream = connects.recv().await.unwrap();
        greets(&mut c).await;
        let create = next_of(&mut c).await;
        let whole = |request, octets: Bytes| {
            wire::record(wire::DONE, request, &Load::Whole(octets).encode())
        };
        let made = whole(create.request, wire::encode_collections(&[policy()]));
        c.write_all(&made).await.unwrap();
        let get = next_of(&mut c).await.request;
        c.write_all(&whole(get, Bytes::new())).await.unwrap();
        let gives = async |c: &mut DuplexStream, item: Item| {
            let item = wire::record(wire::ITEM, get, &item.encode());
            c.write_all(&item).await.unwrap();
        };
        let value = |r: &wire::Record| match Ask::decode(r.typ, &r.body).unwrap() {
            Ask::Value { version, fetch, .. } => (version, fetch),
            other => panic!("{other:?}"),
        };
        for (path, i) in [("/a", 1), ("/b", 2), ("/c", 3)] {
            gives(&mut c, kept(path, i, None)).await;
        }
        gives(&mut c, kept("/d", 4, Some(b"d"))).await;
        // One of them isn't here.
        for i in 1..=3 {
            let ask = next_of(&mut c).await;
            assert_eq!(value(&ask), (version(i), false));
            let answer = match i {
                2 => {
                    let later = Refused {
                        reason: Reason::new(NextStep::RetryLater, 128),
                        ..no(1)
                    };
                    let later = wire::encode_refused(&later);
                    wire::record(wire::REFUSED, ask.request, &later)
                }
                _ => whole(ask.request, Bytes::from(vec![i; 3])),
            };
            c.write_all(&answer).await.unwrap();
            if i == 2 {
                // Of the others, beside what comes next.
                let ask = next_of(&mut c).await;
                assert_eq!(value(&ask), (version(2), true));
            }
        }
        gives(&mut c, kept("/b", 5, Some(b"new"))).await;
        let stop = next_of(&mut c).await;
        assert_eq!(stop.typ, wire::STOP, "nobody wants it any more");
        let message = Message {
            path: n("/m"),
            bytes: Bytes::new(),
            by: n("/bob"),
            device: n("/bob/d"),
            channel: 1,
            seq: 1,
        };
        let load = Load::InParts(200_000);
        gives(&mut c, Item::Live { message, load }).await;
        for part in [100_000, 100_000, 0] {
            let part = wire::record(wire::PART, get, &vec![1; part]);
            c.write_all(&part).await.unwrap();
        }
        for _ in 0..2 {
            let more = next_of(&mut c).await;
            assert_eq!((more.typ, more.request), (wire::MORE, get));
            assert_eq!(wire::decode_more(&more.body), Ok(100_000));
        }
    };
    let program = async {
        let session = Arc::new(Scripted(tell));
        let data = Data::open(session, Options::default()).await.unwrap();
        let c = data.create(Sharing::Shared).await.unwrap();
        let mut items = c.get(Select::Prefix(Name::root())).await.unwrap();
        let mut got = Vec::new();
        for _ in 0..5 {
            match items.next().await.unwrap().unwrap() {
                Got::Kept(k) => got.push((k.path.to_string(), k.value.unwrap().len())),
                Got::Live(m) => got.push((m.path.to_string(), m.bytes.len())),
            }
        }
        let expected = [("/a", 3), ("/c", 3), ("/d", 1), ("/b", 3), ("/m", 200_000)];
        assert_eq!(got, expected.map(|(p, n)| (p.to_owned(), n)));
    };
    tokio::join!(service, program);
}

fn stands_at(path: &str, i: u8, value: Option<&'static [u8]>) -> Item {
    Item::Kept(Kept {
        path: n(path),
        value: value.map(Bytes::from_static),
        version: Some(version(i)),
        by: n("/bob"),
        device: n("/bob/d"),
        said_again_by: None,
        heads: vec![version(i)],
        omitted: 0,
    })
}

/// A connection taken in, and the stream asked for over it.
async fn streams(
    connects: &mut tokio::sync::mpsc::UnboundedReceiver<DuplexStream>,
    creates: bool,
) -> (DuplexStream, u32) {
    let mut c = connects.recv().await.unwrap();
    greets(&mut c).await;
    if creates {
        let ask = next_of(&mut c).await.request;
        answers(&mut c, ask, wire::encode_collections(&[policy()])).await;
    }
    let get = next_of(&mut c).await;
    assert!(matches!(
        Ask::decode(get.typ, &get.body),
        Ok(Ask::Get { .. })
    ));
    answers(&mut c, get.request, Bytes::new()).await;
    (c, get.request)
}

async fn answers(c: &mut DuplexStream, request: u32, octets: Bytes) {
    let done = wire::record(wire::DONE, request, &Load::Whole(octets).encode());
    c.write_all(&done).await.unwrap();
}

async fn refuses(c: &mut DuplexStream, request: u32, class: NextStep) {
    let why = Refused {
        reason: Reason::new(class, 9),
        why: "so".into(),
        retry_after_ms: None,
    };
    let no = wire::record(wire::REFUSED, request, &wire::encode_refused(&why));
    c.write_all(&no).await.unwrap();
}

async fn gives(c: &mut DuplexStream, get: u32, item: &Item) {
    let item = wire::record(wire::ITEM, get, &item.encode());
    c.write_all(&item).await.unwrap();
}

/// The next request but for what says how much of a stream was taken.
async fn asked(c: &mut DuplexStream) -> (u32, Ask) {
    loop {
        let r = next_of(c).await;
        if r.typ != wire::MORE {
            return (r.request, Ask::decode(r.typ, &r.body).unwrap());
        }
    }
}

/// cl18: of 10,000 paths one changed while the connection was away and one is gone: just these
/// are given, and that something is gone only once that is known.
#[tokio::test(start_paused = true)]
async fn cl18_of_many_paths_only_what_changed_is_given_again() {
    const MANY: usize = 10_000;
    let (tell, mut connects) = tokio::sync::mpsc::unbounded_channel();
    let path = |i: usize| format!("/{i:05}");
    let service = async move {
        let (mut c, get) = streams(&mut connects, true).await;
        for i in 0..MANY {
            gives(&mut c, get, &stands_at(&path(i), 1, Some(b"v"))).await;
        }
        gives(&mut c, get, &Item::Begun).await;
        drop(c);
        let (mut c, get) = streams(&mut connects, false).await;
        for i in (0..MANY).filter(|i| *i != 7) {
            let v = if i == 5 { 2 } else { 1 };
            gives(&mut c, get, &stands_at(&path(i), v, Some(b"v"))).await;
        }
        gives(&mut c, get, &Item::Begun).await;
        for known in [false, true] {
            let (request, ask) = asked(&mut c).await;
            let Ask::Read { path: of, .. } = ask else {
                panic!("{ask:?}")
            };
            assert_eq!(of, n(&path(7)));
            match known {
                false => refuses(&mut c, request, NextStep::RetryLater).await,
                true => answers(&mut c, request, Bytes::new()).await,
            }
        }
        c
    };
    let program = async {
        let session = Arc::new(Scripted(tell));
        let data = Data::open(session, Options::default()).await.unwrap();
        let c = data.create(Sharing::Shared).await.unwrap();
        let mut items = c.get(Select::Prefix(Name::root())).await.unwrap();
        for i in 0..MANY {
            match items.next().await.unwrap() {
                Ok(Got::Kept(k)) => assert_eq!(k.path, n(&path(i))),
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(items.next().await, Some(Err(Notice::Gap)));
        for (i, v) in [(5, Some(version(2))), (7, None)] {
            match items.next().await.unwrap() {
                Ok(Got::Kept(k)) => assert_eq!((k.path, k.version), (n(&path(i)), v)),
                other => panic!("{other:?}"),
            }
        }
        items
    };
    let (_c, mut items) = tokio::join!(service, program);
    let more = tokio::time::timeout(Duration::from_secs(300), items.next()).await;
    assert!(more.is_err(), "{more:?}");
}

/// Somebody may be in again whom the rules of one device call removed: who lets them go says by
/// which rules they saw them in, whether the app asked before or not.
#[tokio::test(start_paused = true)]
async fn letting_go_looks_who_is_in_first() {
    let (tell, mut connects) = tokio::sync::mpsc::unbounded_channel();
    let service = async move {
        let mut c: DuplexStream = connects.recv().await.unwrap();
        greets(&mut c).await;
        let own = PolicyId {
            owner: n("/bob"),
            ..policy()
        };
        let ask = next_of(&mut c).await.request;
        answers(&mut c, ask, wire::encode_collections(&[own])).await;
        for i in [1, 2] {
            let (request, ask) = asked(&mut c).await;
            assert!(matches!(ask, Ask::Members(_)), "{ask:?}");
            let version = version(i).name().clone();
            let members = Members {
                owner: n("/bob"),
                writers: vec![n("/bob"), n("/carol")],
                readers: Vec::new(),
                settled: true,
                version: version.clone(),
                heard: None,
            };
            answers(&mut c, request, wire::encode_members(&members)).await;
            let (request, ask) = asked(&mut c).await;
            assert!(matches!(ask, Ask::LetGo { seen, .. } if seen == Some(version)));
            answers(&mut c, request, wire::encode_let_go(&LetGo::Done)).await;
        }
        c
    };
    let program = async {
        let session = Arc::new(Scripted(tell));
        let data = Data::open(session, Options::default()).await.unwrap();
        let c = data.create(Sharing::Shared).await.unwrap();
        for _ in 0..2 {
            let gone = c.let_go(&n("/carol"), None).await;
            assert_eq!(gone.unwrap(), LetGo::Done);
        }
    };
    tokio::join!(service, program);
}

/// A value that can't be read is told once, holds nothing up, and is given when it can be.
#[tokio::test(start_paused = true)]
async fn a_value_that_cannot_be_read_is_told() {
    let (tell, mut connects) = tokio::sync::mpsc::unbounded_channel();
    let service = async move {
        let (mut c, get) = streams(&mut connects, true).await;
        gives(&mut c, get, &stands_at("/a", 1, None)).await;
        gives(&mut c, get, &stands_at("/b", 2, Some(b"b"))).await;
        gives(&mut c, get, &Item::Begun).await;
        for others in [false, true] {
            let (request, ask) = asked(&mut c).await;
            assert!(matches!(ask, Ask::Value { fetch, .. } if fetch == others));
            refuses(&mut c, request, NextStep::FixRequest).await;
        }
        let (_, get_again) = {
            drop(c);
            let (mut c, get) = streams(&mut connects, false).await;
            gives(&mut c, get, &stands_at("/a", 1, None)).await;
            gives(&mut c, get, &stands_at("/b", 2, Some(b"b"))).await;
            gives(&mut c, get, &Item::Begun).await;
            let (request, ask) = asked(&mut c).await;
            assert!(matches!(ask, Ask::Value { fetch: true, .. }));
            answers(&mut c, request, Bytes::from_static(b"a")).await;
            (get, c)
        };
        get_again
    };
    let program = async {
        let session = Arc::new(Scripted(tell));
        let data = Data::open(session, Options::default()).await.unwrap();
        let c = data.create(Sharing::Shared).await.unwrap();
        let mut items = c.get(Select::Prefix(Name::root())).await.unwrap();
        match items.next().await.unwrap() {
            Err(Notice::Unreadable {
                path,
                version: v,
                why,
            }) => {
                assert_eq!((path, v), (n("/a"), version(1)));
                assert_eq!(why.reason.next(), NextStep::FixRequest);
            }
            other => panic!("{other:?}"),
        }
        let kept = |got| match got {
            Some(Ok(Got::Kept(k))) => (k.path.to_string(), k.value.unwrap()),
            other => panic!("{other:?}"),
        };
        let b = kept(items.next().await);
        assert_eq!((&*b.0, &b.1[..]), ("/b", &b"b"[..]));
        assert_eq!(items.next().await, Some(Err(Notice::Gap)));
        let a = kept(items.next().await);
        assert_eq!((&*a.0, &a.1[..]), ("/a", &b"a"[..]));
    };
    tokio::join!(service, program);
}

/// Something whose path can't be read is told once with the empty path, over a new connection too,
/// and given as over when it is.
#[tokio::test(start_paused = true)]
async fn that_something_has_no_path_yet_is_told_once() {
    let (tell, mut connects) = tokio::sync::mpsc::unbounded_channel();
    let service = async move {
        let (mut c, get) = streams(&mut connects, true).await;
        for i in [1, 2] {
            gives(&mut c, get, &stands_at("/", i, None)).await;
        }
        gives(&mut c, get, &Item::Begun).await;
        gives(&mut c, get, &stands_at("/b", 3, Some(b"b"))).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        drop(c);
        let (mut c, get) = streams(&mut connects, false).await;
        gives(&mut c, get, &stands_at("/", 1, None)).await;
        gives(&mut c, get, &stands_at("/b", 3, Some(b"b"))).await;
        gives(&mut c, get, &Item::Begun).await;
        let over = Item::Kept(Kept {
            path: Name::root(),
            value: None,
            version: None,
            by: Name::root(),
            device: Name::root(),
            said_again_by: None,
            heads: Vec::new(),
            omitted: 0,
        });
        gives(&mut c, get, &over).await;
        c
    };
    let program = async {
        let session = Arc::new(Scripted(tell));
        let data = Data::open(session, Options::default()).await.unwrap();
        let c = data.create(Sharing::Shared).await.unwrap();
        let mut items = c.get(Select::Path(n("/b"))).await.unwrap();
        match items.next().await.unwrap() {
            Err(Notice::Unreadable { path, version, why }) => {
                assert!(path.is_empty() && version == self::version(1));
                assert_eq!(why.reason, Reason::new(NextStep::RetryLater, 67));
            }
            other => panic!("{other:?}"),
        }
        let mut kept = Vec::new();
        for _ in 0..3 {
            kept.push(match items.next().await.unwrap() {
                Ok(Got::Kept(k)) => (k.path.to_string(), k.value.is_some()),
                Err(Notice::Gap) => ("gap".into(), true),
                Err(Notice::NoneHidden) => ("none hidden".into(), true),
                other => panic!("{other:?}"),
            });
        }
        let want = [("/b", true), ("gap", true), ("none hidden", true)];
        assert_eq!(kept, want.map(|(path, is)| (path.to_owned(), is)));
    };
    tokio::join!(service, program);
}

/// The fields of a record made by hand: each of one octet of type and one of length.
fn by_hand(fields: &[(u8, &[u8])]) -> Bytes {
    let one = |(typ, v): &(u8, &[u8])| [&[*typ, u8::try_from(v.len()).unwrap()], *v].concat();
    fields.iter().flat_map(one).collect()
}

/// `body` with a field behind it that isn't known: of an even type it may be passed over.
fn and(body: &Bytes, typ: u8) -> Bytes {
    [&body[..], &by_hand(&[(typ, b"new")])[..]].concat().into()
}

/// The app is told to be updated.
fn is_old_app(e: &Refused) -> bool {
    e.reason == Reason::new(NextStep::Upgrade, 192) && e.why.ends_with("update the app")
}

/// cl20: what a newer service says that this program can do without is passed over in every record,
/// also where an answer without anything has a meaning; what it has to know is told as newer.
#[test]
fn cl20_a_newer_record_is_read_as_far_as_it_is_known() {
    let (even, odd) = (0xCC, 0xCB);
    let nothing = and(&Bytes::new(), even);
    assert_eq!(wire::decode_standing(&nothing), Ok(None));
    assert_eq!(wire::decode_read(&nothing, &n("/a")), Ok(None));
    assert_eq!(wire::decode_let_go(&nothing), Ok(LetGo::Done));
    assert_eq!(wire::decode_saved(&nothing), Ok(None));
    let everything = Push::decode(65, &nothing);
    assert_eq!(everything, Ok(Push::Changed(Changed::All)));
    let members = Members {
        owner: n("/alice"),
        writers: vec![n("/alice")],
        readers: Vec::new(),
        settled: true,
        version: n("/v"),
        heard: None,
    };
    let encoded = wire::encode_members(&members);
    assert_eq!(wire::decode_members(&and(&encoded, even)), Ok(members));
    let newer = Err(FieldError::Unknown(odd.into()));
    assert_eq!(wire::decode_members(&and(&encoded, odd)), newer);
    // Also where another field should be.
    let before = [&by_hand(&[(odd, b"")])[..], &encoded[..]].concat();
    assert_eq!(wire::decode_members(&before.into()), newer);
    assert!(matches!(
        wire::decode_sharing(&by_hand(&[(0xB5, &[9])])),
        Err(FieldError::Unknown(_))
    ));

    // A collection of a kind there will be is missing in the list, and the others are there.
    let other = n("/alice/later/1").encode_to_tlv();
    let list = wire::encode_collections(&[policy()]);
    let list = [&by_hand(&[(0x81, &other)])[..], &list[..]].concat();
    assert_eq!(wire::decode_collections(&list.into()), Ok(vec![policy()]));

    // So with a code: it is shown, and can be closed.
    let code = |state| CodeEntry {
        id: [4; 16],
        collection: policy(),
        role: Role::Read,
        until_ms: 7,
        state,
        waiting: None,
    };
    let all = [code(CodeState::Closed), code(CodeState::Expired)];
    let mut encoded = wire::encode_codes(&all).to_vec();
    // The state is the last octet of an entry.
    *encoded.last_mut().unwrap() = 9;
    let read = wire::decode_codes(&encoded.into()).unwrap();
    assert_eq!(read[0], all[0]);
    assert_eq!((read[1].id, read[1].until_ms), ([4; 16], 7));
    assert_eq!(
        (read[1].role, &read[1].state),
        (Role::Write, &CodeState::Open)
    );
    assert!(is_old_app(read[1].waiting.as_ref().unwrap()));
}

/// cl20: an alert that isn't known is for a person to read all the same, with the words of who
/// tells it, or that there is something newer.
#[test]
fn cl20_a_newer_alert_is_still_read() {
    let why = "they said".as_bytes();
    let newer = |fields: &[(u8, &[u8])]| match Push::decode(72, &by_hand(fields)) {
        Ok(Push::Alert(Alert { what, why, .. })) => (what, why),
        other => panic!("{other:?}"),
    };
    let device = n("/a").encode_to_tlv();
    let of = |kind| What::Newer { kind };
    let said = newer(&[(0xBD, &[200]), (0x93, &device), (0xA5, why)]);
    assert_eq!(said, (of(200), "they said".into()));
    // One that is known and says more that matters.
    let said = newer(&[(0xBD, &[4]), (0xA5, why), (0xCB, b"")]);
    assert_eq!(said, (of(4), "they said".into()));
    let (what, why) = newer(&[(0xBD, &[200])]);
    assert_eq!(what, of(200));
    assert!(why.contains("newer than this app knows"), "{why}");
}

/// cl20: what a newer service tells, gives and answers ends neither the session nor a stream: an
/// unknown record is left out, an unknown item is told once, with what comes behind it, and an
/// answer that can't be read is refused to who asked.
#[tokio::test(start_paused = true)]
async fn cl20_nothing_newer_ends_a_session_or_a_stream() {
    let (tell, mut connects) = tokio::sync::mpsc::unbounded_channel();
    let service = async move {
        let (mut c, get) = streams(&mut connects, true).await;
        let mut says = async |typ, request, body: &[u8]| {
            let record = wire::record(typ, request, body);
            c.write_all(&record).await.unwrap();
        };
        says(99, 0, b"\x01\x02not even fields").await;
        says(100, 7, b"").await;
        let alert = by_hand(&[(0xBD, &[200]), (0xA5, b"read this")]);
        says(72, 0, &alert).await;
        for _ in 0..2 {
            says(wire::ITEM, get, &by_hand(&[(0xBD, &[90]), (0xAF, &[0; 8])])).await;
            says(wire::PART, get, &[0; 1_000]).await;
            says(wire::PART, get, b"").await;
        }
        let value = stands_at("/a", 1, Some(b"a")).encode();
        says(wire::ITEM, get, &and(&value, 0xCC)).await;
        says(wire::ITEM, get, &Item::Begun.encode()).await;
        let (request, ask) = asked(&mut c).await;
        assert!(matches!(ask, Ask::Members(_)), "{ask:?}");
        answers(&mut c, request, by_hand(&[(0xCB, b"")])).await;
        let (request, _) = asked(&mut c).await;
        let no = by_hand(&[(0xA3, &[250, 1]), (0xA5, b"a new reason"), (0xCC, b"")]);
        let no = wire::record(wire::REFUSED, request, &no);
        c.write_all(&no).await.unwrap();
        let (request, _) = asked(&mut c).await;
        answers(&mut c, request, wire::encode_codes(&[])).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        c
    };
    let program = async {
        let session = Arc::new(Scripted(tell));
        let data = Data::open(session, Options::default()).await.unwrap();
        let c = data.create(Sharing::Shared).await.unwrap();
        let mut items = c.get(Select::Prefix(Name::root())).await.unwrap();
        match items.next().await.unwrap() {
            Err(Notice::Newer { why }) => assert!(is_old_app(&why), "{why}"),
            other => panic!("{other:?}"),
        }
        match items.next().await.unwrap() {
            Ok(Got::Kept(k)) => assert_eq!(k.value, Some(Bytes::from_static(b"a"))),
            other => panic!("{other:?}"),
        }
        assert!(is_old_app(&c.members().await.unwrap_err()));
        let e = c.members().await.unwrap_err();
        assert_eq!(
            (e.reason.next(), &*e.why),
            (NextStep::Upgrade, "a new reason")
        );
        assert!(c.codes().await.unwrap().is_empty());
        let news = data.news().next().await.unwrap();
        let what = What::Newer { kind: 200 };
        assert_eq!(
            news,
            crate::News::Alert(Alert::new(what, "read this".into()))
        );
    };
    tokio::join!(service, program);
}

/// cl20: an item whose kind is known and that says more that matters isn't left out: it may be the
/// stream's end, or that something was removed. The stream ends, for good, and says so, and the
/// session goes on.
#[tokio::test(start_paused = true)]
async fn cl20_what_takes_something_away_is_never_left_out() {
    let ends = Item::Notice(Told::KeptEnded { why: no(1) }).encode();
    let removes = by_hand(&[(0xBD, &[1]), (0x99, &n("/a").encode_to_tlv()), (0x9D, b"")]);
    let begun = Item::Begun.encode();
    for says in [ends, removes, stands_at("/a", 2, None).encode(), begun] {
        let (tell, mut connects) = tokio::sync::mpsc::unbounded_channel();
        let service = async move {
            let (mut c, get) = streams(&mut connects, true).await;
            gives(&mut c, get, &stands_at("/a", 1, Some(b"a"))).await;
            let newer = wire::record(wire::ITEM, get, &and(&says, 0xCB));
            c.write_all(&newer).await.unwrap();
            // It is given up here too, and nothing of it is heard any more.
            gives(&mut c, get, &stands_at("/b", 3, Some(b"b"))).await;
            let stop = next_of(&mut c).await;
            assert_eq!((stop.typ, stop.request), (wire::STOP, get));
            let (request, _) = asked(&mut c).await;
            answers(&mut c, request, wire::encode_codes(&[])).await;
            c
        };
        let program = async {
            let session = Arc::new(Scripted(tell));
            let data = Data::open(session, Options::default()).await.unwrap();
            let c = data.create(Sharing::Shared).await.unwrap();
            let mut items = c.get(Select::Prefix(Name::root())).await.unwrap();
            assert!(matches!(items.next().await, Some(Ok(Got::Kept(_)))));
            let next = tokio::time::timeout(Duration::from_secs(60), items.next()).await;
            match next.expect("the stream says nothing").unwrap() {
                Err(Notice::KeptEnded { cause, why }) => {
                    assert_eq!(cause, Cause::Outdated);
                    assert!(is_old_app(&why), "{why}");
                }
                other => panic!("{other:?}"),
            }
            assert_eq!(items.next().await, None);
            assert!(c.codes().await.unwrap().is_empty());
        };
        tokio::join!(service, program);
    }
}

/// A message that breaks off, as when the app lost the right to it, is nobody's; what comes
/// instead of its rest is given.
#[tokio::test(start_paused = true)]
async fn a_message_may_break_off() {
    let (tell, mut connects) = tokio::sync::mpsc::unbounded_channel();
    let service = async move {
        let mut c: DuplexStream = connects.recv().await.unwrap();
        greets(&mut c).await;
        for octets in [wire::encode_collections(&[policy()]), Bytes::new()] {
            let ask = next_of(&mut c).await.request;
            let done = wire::record(wire::DONE, ask, &Load::Whole(octets).encode());
            c.write_all(&done).await.unwrap();
        }
        let message = Message {
            path: n("/m"),
            bytes: Bytes::new(),
            by: n("/bob"),
            device: n("/bob/d"),
            channel: 1,
            seq: 1,
        };
        let load = Load::InParts(300_000);
        let begins = Item::Live { message, load }.encode();
        let ends = Item::Notice(Told::KeptEnded { why: no(1) }).encode();
        for (typ, body) in [
            (wire::ITEM, begins),
            (wire::PART, Bytes::from(vec![1; 1_000])),
            (wire::ITEM, ends),
        ] {
            c.write_all(&wire::record(typ, 2, &body)).await.unwrap();
        }
        c
    };
    let program = async {
        let session = Arc::new(Scripted(tell));
        let data = Data::open(session, Options::default()).await.unwrap();
        let c = data.create(Sharing::Shared).await.unwrap();
        let mut items = c.get(Select::Path(n("/m"))).await.unwrap();
        let last = Notice::KeptEnded {
            cause: Cause::NotAllowed,
            why: no(1),
        };
        assert_eq!(items.next().await, Some(Err(last)));
        assert!(items.next().await.is_none());
    };
    tokio::join!(service, program);
}

/// Whoever is told why the connection is closed says so, and what is asked next goes over a new
/// one.
#[tokio::test(start_paused = true)]
async fn why_it_is_closed_is_said() {
    let (tell, mut connects) = tokio::sync::mpsc::unbounded_channel();
    let service = async move {
        let mut c: DuplexStream = connects.recv().await.unwrap();
        greets(&mut c).await;
        let done = |ask, octets| wire::record(wire::DONE, ask, &Load::Whole(octets).encode());
        for octets in [wire::encode_collections(&[policy()]), Bytes::new()] {
            let ask = next_of(&mut c).await.request;
            c.write_all(&done(ask, octets)).await.unwrap();
        }
        let why = wire::record(wire::REFUSED, 0, &wire::encode_refused(&no(7)));
        c.write_all(&why).await.unwrap();
        drop(c);
        let mut c: DuplexStream = connects.recv().await.unwrap();
        greets(&mut c).await;
        let ask = next_of(&mut c).await.request;
        c.write_all(&done(ask, Bytes::new())).await.unwrap();
        c
    };
    let program = async {
        let session = Arc::new(Scripted(tell));
        let data = Data::open(session, Options::default()).await.unwrap();
        let c = data.create(Sharing::Shared).await.unwrap();
        let mut items = c.get(Select::Path(n("/m"))).await.unwrap();
        let last = Notice::KeptEnded {
            cause: Cause::NotAllowed,
            why: no(7),
        };
        assert_eq!(items.next().await, Some(Err(last)));
        assert!(data.collections().await.unwrap().is_empty());
    };
    tokio::join!(service, program);
}

/// While nobody can be reached those who wait hear it together, and don't each try in turn.
#[tokio::test(start_paused = true)]
async fn who_waits_for_a_connection_waits_once() {
    let (tell, mut connects) = tokio::sync::mpsc::unbounded_channel();
    let session = Arc::new(Scripted(tell));
    let (data, first) = tokio::join!(
        async { Data::open(session, Options::default()).await.unwrap() },
        async {
            let mut c = connects.recv().await.unwrap();
            greets(&mut c).await;
            c
        }
    );
    drop(first);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let begun = tokio::time::Instant::now();
    let all = futures::future::join_all((0..10).map(|_| data.collections()));
    // It connects, and nobody greets.
    let (all, mut silent) = (all.await, Vec::new());
    while let Ok(c) = connects.try_recv() {
        silent.push(c);
    }
    assert!(all.iter().all(Result::is_err));
    assert_eq!(silent.len(), 1);
    assert!(begun.elapsed() < Duration::from_secs(31));
}

/// A request given up is taken back, and its answer, late, is nobody's. What is known and makes no
/// sense ends the core.
#[tokio::test(start_paused = true)]
async fn a_request_given_up_is_taken_back() {
    let (core, mut theirs) = scripted(None).await;
    let p = policy();
    let gone = tokio::time::timeout(Duration::from_secs(1), core.may_read(&p)).await;
    assert!(gone.is_err());
    let ask = next_of(&mut theirs).await;
    let stop = next_of(&mut theirs).await;
    assert_eq!((stop.typ, stop.request), (wire::STOP, ask.request));
    let late = wire::record(wire::DONE, ask.request, &Load::Whole(Bytes::new()).encode());
    theirs.write_all(&late).await.unwrap();
    let answers = async {
        let ask = next_of(&mut theirs).await;
        for part in [&Load::InParts(2).encode()[..], b"a", b"b", b""] {
            let typ = match part.len() {
                0 | 1 => wire::PART,
                _ => wire::DONE,
            };
            let record = wire::record(typ, ask.request, part);
            theirs.write_all(&record).await.unwrap();
        }
    };
    let v = version(1);
    let (value, ()) = tokio::join!(core.value(&p, &v, false), answers);
    assert_eq!(value.unwrap(), "ab");
    // Whether a key stands, and not which.
    let broken = wire::record(66, 0, &[]);
    theirs.write_all(&broken).await.unwrap();
    core.ended().await;
}

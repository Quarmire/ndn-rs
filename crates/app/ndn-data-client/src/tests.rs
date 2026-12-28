//! The records, and what a [`RemoteCore`] does when the other side doesn't answer or ends.

use std::collections::BTreeSet;
use std::fmt::Debug;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_channel::{Core as _, Found, Object, Parties, Standing};
use ndn_object::VersionName;
use ndn_packet::fields::FieldError;
use ndn_packet::{Name, NameComponent};
use ndn_policy::{Changed, PolicyId, Signer};
use ndn_refusal::{NextStep, Reason, Refused};
use tokio::io::{AsyncWriteExt, DuplexStream};

use crate::RemoteCore;
use crate::wire::{self, Ask, Done, Hello, Mine, Push};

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
    assert_eq!(decode(&with(0xC0)).as_ref(), Ok(value));
    assert_eq!(decode(&with(0xC1)), Err(FieldError::Unknown(0xC1)));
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
        Done::Whole(Bytes::from_static(b"x")),
        Done::InParts(1 << 30),
    ] {
        holds(&done, &done.encode(), Done::decode);
    }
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
        let welcome = wire::record(wire::WELCOME, 0, &mine().encode());
        theirs.write_all(&welcome).await.unwrap();
        theirs
    };
    let (core, theirs) = tokio::join!(RemoteCore::connect(ours, [1; 16], "case", before), greets);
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

/// A request given up is taken back, and its answer, late, is nobody's. What isn't understood
/// ends the core.
#[tokio::test(start_paused = true)]
async fn a_request_given_up_is_taken_back() {
    let (core, mut theirs) = scripted(None).await;
    let p = policy();
    let gone = tokio::time::timeout(Duration::from_secs(1), core.may_read(&p)).await;
    assert!(gone.is_err());
    let ask = next_of(&mut theirs).await;
    let stop = next_of(&mut theirs).await;
    assert_eq!((stop.typ, stop.request), (wire::STOP, ask.request));
    let late = wire::record(wire::DONE, ask.request, &Done::Whole(Bytes::new()).encode());
    theirs.write_all(&late).await.unwrap();
    let answers = async {
        let ask = next_of(&mut theirs).await;
        for part in [&Done::InParts(2).encode()[..], b"a", b"b", b""] {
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
    let odd = wire::record(99, 0, &[]);
    theirs.write_all(&odd).await.unwrap();
    core.ended().await;
}

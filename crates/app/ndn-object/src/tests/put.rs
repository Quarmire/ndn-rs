//! p1–p6: put, streams, admit, value, Net.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_app::{InProcConnection, Node};
use ndn_face_local::InProcFace;
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Data, Interest, Name};
use ndn_refusal::NextStep;
use ndn_signer::CountingSigner;
use ndn_transport::{FaceId, Transport};
use tokio_util::sync::CancellationToken;

use super::wire::signed_version;
use super::*;
use crate::wire::{Body, Carried, OBJ, Object, decode_object, encode_object, sha256};
use crate::{Alert, Forget, Net};

fn envelope(s: &Store, v: &VersionName) -> Object {
    let wire = s.fetch(v.name()).unwrap().unwrap();
    decode_object(Data::decode(wire).unwrap().content().unwrap()).unwrap()
}

/// Nothing is put in clear under a policy whose id says that it is for few, whoever asks and
/// whatever its rules say; the rules themselves are, and what is under any other id.
#[tokio::test]
async fn p9_nothing_for_few_is_put_in_clear() {
    let (_, s) = test_store();
    let a = alice(&s);
    for word in ["private", "shared"] {
        let p = a.put(pol_draft(&a, word).await).await.unwrap();
        let e = a.put(data_draft(&a, "x", &p, vec![1]).await).await;
        assert!(is(&e.unwrap_err(), NextStep::RetryLater, 4), "{word}");
        let both = vec![data_draft(&a, "y", &p, Vec::new()).await];
        let e = a.put_many(both).await;
        assert!(is(&e.unwrap_err(), NextStep::RetryLater, 4), "{word}");
    }
    let p = a.put(pol_draft(&a, "shares").await).await.unwrap();
    a.put(data_draft(&a, "shared", &p, vec![1]).await)
        .await
        .unwrap();

    let root = [7; 16];
    let few = |pid: Name| crate::is_for_few(&pid);
    assert!(few(Name::root().append(root).append("shared")));
    assert!(!few(Name::root().append(root)));
    assert!(!few(Name::root().append("shared")));
    assert!(!few(Name::root().append("x").append("shared")));
    assert!(!few(Name::root().append(root).append("a").append("shared")));
    assert!(!few(Name::root().append(root).append("shared").append("a")));
}

/// A version's Name must fit in a notice, or nobody could be told of it.
#[tokio::test]
async fn p1_a_name_too_long_to_announce_is_refused() {
    let (_, s) = test_store();
    let a = alice(&s);
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    let named = async |id: usize| data_draft(&a, &"x".repeat(id), &p, vec![1]).await;
    let e = a.put(named(4_096).await).await.unwrap_err();
    assert_eq!(e.reason.next(), NextStep::FixRequest);
    assert!(
        e.why.contains("4096") && e.why.contains("shorten"),
        "{}",
        e.why
    );
    let v = a.put(named(3_900).await).await.unwrap();
    assert!(v.name().encode_to_tlv().len() <= 4_096);
}

#[tokio::test]
async fn p1_wseq_wprev_and_reopen() {
    let (ts, s) = test_store();
    let a = alice(&s);
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    let d1 = a
        .put(data_draft(&a, "d", &p, vec![1; 1024]).await)
        .await
        .unwrap();
    let d2 = a
        .put(data_draft(&a, "d", &p, vec![2; 1025]).await)
        .await
        .unwrap();
    let (op, o1, o2) = (envelope(&s, &p), envelope(&s, &d1), envelope(&s, &d2));
    assert!(
        op.seq < o1.seq && o1.seq < o2.seq,
        "WSEQ strictly increasing"
    );
    assert_eq!(op.wprev, None, "a stream's first version has no WPREV");
    assert_eq!(
        o2.wprev.as_ref(),
        Some(d1.name()),
        "WPREV is the previous Name"
    );
    assert!(
        matches!(o1.value, Carried::Plain(Body::Inline(_))),
        "1,024 octets inline"
    );
    assert!(
        matches!(o2.value, Carried::Plain(Body::Blob(_))),
        "1,025 octets in pieces"
    );
    let mut p2 = pol_draft(&a, "p").await;
    p2.parents = vec![p.clone()];
    let pv2 = a.put(p2).await.unwrap();
    assert_eq!(
        envelope(&s, &pv2).seq,
        o2.seq + 1,
        "a new policy version continues the same stream"
    );

    a.close().await.unwrap();
    drop(a);
    let a = alice(&s);
    let d3 = a.put(data_draft(&a, "d", &p, vec![3]).await).await.unwrap();
    let o3 = envelope(&s, &d3);
    assert!(o3.seq > 64, "a clean reopen resumes above R: {}", o3.seq);
    assert_eq!(
        o3.wprev.as_ref(),
        Some(pv2.name()),
        "a clean reopen keeps WPREV"
    );

    drop(a);
    let a = alice(&s);
    let d4 = a.put(data_draft(&a, "d", &p, vec![4]).await).await.unwrap();
    let o4 = envelope(&s, &d4);
    assert!(
        o4.seq > 128,
        "an unclean reopen resumes above R: {}",
        o4.seq
    );
    assert_eq!(
        o4.wprev, None,
        "after an unclean reopen the next WPREV is absent"
    );
    drop(ts);
}

#[tokio::test]
async fn p2_failed_sync_is_sticky_and_signs_nothing() {
    let (ts, s) = test_store();
    let signer = Arc::new(CountingSigner::new(TestSigner::new(7, KEY)));
    let a = objects(&s, signer.clone(), TestSigner::new(7, KEY).public()).unwrap();
    let d = pol_draft(&a, "p").await;
    ts.fail_sync
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let e = a.put(d.clone()).await.unwrap_err();
    assert!(
        is(&e, NextStep::FixLocal, 1),
        "a failed sync is FixLocal 1: {e}"
    );
    ts.fail_sync
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let e = a.put(d).await.unwrap_err();
    assert!(
        is(&e, NextStep::FixLocal, 1),
        "a failed sync is sticky: {e}"
    );
    assert_eq!(
        signer.calls().sign + signer.calls().sign_many,
        0,
        "the signer was never called"
    );
}

/// However often a signature is refused, as by a locked keyring, the next version can be put;
/// and the positions nothing was signed at stay unused.
#[tokio::test]
async fn p3_refused_signatures_block_no_later_put() {
    let (_, s) = test_store();
    let refusing = TestSigner::new(7, KEY);
    let own = refusing.public();
    let a = objects(&s, Arc::new(RefuseSecond(refusing)), own).unwrap();
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    for _ in 0..6 {
        let two = vec![
            data_draft(&a, "x", &p, vec![1]).await,
            data_draft(&a, "y", &p, vec![2]).await,
        ];
        let e = a.put_many(two).await.unwrap_err();
        assert_eq!(e.reason, refuse().reason);
    }
    let v = a.put(data_draft(&a, "x", &p, vec![1]).await).await.unwrap();
    let (first, last) = (envelope(&s, &p), envelope(&s, &v));
    assert_eq!(last.wprev.as_ref(), Some(p.name()));
    assert_eq!(last.seq, first.seq + 13);
}

#[tokio::test]
async fn p3_put_many_all_or_nothing() {
    let (ts, s) = test_store();
    let refusing = TestSigner::new(7, KEY);
    let own = refusing.public();
    let a = objects(&s, Arc::new(RefuseSecond(refusing)), own).unwrap();
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    let held = s.held(&n(WRITER));
    let e = a
        .put_many(vec![
            data_draft(&a, "a", &p, vec![1]).await,
            data_draft(&a, "b", &p, vec![2]).await,
        ])
        .await
        .unwrap_err();
    assert_eq!(
        e.reason.next(),
        NextStep::AskOwner,
        "the signer's refusal passes through"
    );
    assert_eq!(s.held(&n(WRITER)), held, "nothing stored");
    drop(a);

    let a = alice(&s);
    let mut many: Vec<Draft> = Vec::new();
    for i in 0..65 {
        many.push(data_draft(&a, &format!("m{i}"), &p, vec![1]).await);
    }
    assert!(
        is(
            &a.put_many(many).await.unwrap_err(),
            NextStep::FixRequest,
            7
        ),
        "65 drafts"
    );
    let half = 33 << 20;
    let big = vec![
        data_draft(&a, "x", &p, vec![0; half]).await,
        data_draft(&a, "y", &p, vec![0; half]).await,
    ];
    assert!(
        is(&a.put_many(big).await.unwrap_err(), NextStep::FixRequest, 7),
        "over 64 MiB"
    );
    a.put(data_draft(&a, "warm", &p, vec![1]).await)
        .await
        .unwrap();
    let applies = ts.applies();
    let vs = a
        .put_many(vec![
            data_draft(&a, "a", &p, vec![1]).await,
            data_draft(&a, "b", &p, vec![2]).await,
            data_draft(&a, "c", &p, vec![3]).await,
        ])
        .await
        .unwrap();
    assert_eq!(
        ts.applies(),
        applies + 3,
        "one apply each: the reservation, the signed record (L6), the versions"
    );
    assert_eq!(
        envelope(&s, &vs[1]).wprev.as_ref(),
        Some(vs[0].name()),
        "WPREV chains within the batch"
    );
    assert_eq!(envelope(&s, &vs[2]).wprev.as_ref(), Some(vs[1].name()));
}

fn own_version(p: &VersionName, seq: u64, signer: &TestSigner, writer: &str) -> Bytes {
    let o = Object {
        kind: 16,
        parents: vec![],
        policy: Some(p.name().clone()),
        signer: crate::key_digest(&signer.public()),
        lane: 0,
        seq,
        wprev: None,
        value: Carried::Plain(Body::Inline(Bytes::from(seq.to_be_bytes().to_vec()))),
    };
    let content = encode_object(&o);
    if writer == WRITER {
        return signed_version(OBJ, b"r", &content, signer);
    }
    let oid = Oid {
        root: ObjectRoot([3; 16]),
        readable: vec![],
    };
    let name =
        crate::wire::version_name(crate::wire::object_prefix(&n(writer), OBJ, &oid), &content);
    signer.sign_now(DataBuilder::new(name, &content))
}

#[tokio::test]
async fn p4_rolled_back_only_when_authenticated() {
    let (_ts, s) = test_store();
    let a = alice(&s);
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    let forger = TestSigner::new(99, KEY);
    let other_key = TestSigner::new(7, "/alice/laptop/KEY/k2");
    for (wire, what) in [
        (own_version(&p, 80, &forger, WRITER), "forged signature"),
        (
            own_version(&p, 81, &TestSigner::new(7, KEY), "/bob/phone"),
            "another W",
        ),
        (own_version(&p, 82, &other_key, WRITER), "another key"),
    ] {
        a.admit(wire).unwrap();
        assert!(a.take_alerts().is_empty(), "{what}: no alert");
    }
    let d = a.put(data_draft(&a, "d", &p, vec![1]).await).await.unwrap();
    assert_eq!(envelope(&s, &d).seq, 2, "nothing changed the reservation");

    a.admit(own_version(&p, 50, &TestSigner::new(7, KEY), WRITER))
        .unwrap();
    let alerts = a.take_alerts();
    assert_eq!(
        alerts,
        vec![Alert::RolledBack {
            stream: ndn_signer::StreamKey {
                key_digest: a.key_digest(),
                pid: p.pid(),
                lane: 0
            },
            reserved: 65,
            seen: 50
        }],
        "an own, validly signed version above the next position is RolledBack"
    );
    drop(a);
    let a = alice(&s);
    let d = a.put(data_draft(&a, "d", &p, vec![2]).await).await.unwrap();
    assert!(
        envelope(&s, &d).seq > 50,
        "after a reopen the next put still signs above it"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p5_concurrent_puts_and_one_writer() {
    let (_ts, s) = test_store();
    let a = Arc::new(alice(&s));
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    let mut tasks = Vec::new();
    for i in 0..16 {
        let (a, p) = (a.clone(), p.clone());
        tasks.push(tokio::spawn(async move {
            a.put(data_draft(&a, &format!("c{i}"), &p, vec![i as u8]).await)
                .await
                .unwrap()
        }));
    }
    let mut seqs = Vec::new();
    for t in tasks {
        seqs.push(envelope(&s, &t.await.unwrap()).seq);
    }
    let mut sorted = seqs.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), 16, "distinct WSEQs: {seqs:?}");
    let last = a
        .ledger()
        .last_wseq(&ndn_signer::StreamKey {
            key_digest: a.key_digest(),
            pid: p.pid(),
            lane: 0,
        })
        .unwrap();
    assert_eq!(last, *sorted.last().unwrap(), "last is the highest");
    let e = alice_again(&s).unwrap_err();
    assert!(
        is(&e, NextStep::FixLocal, 3),
        "a second open is FixLocal 3: {e}"
    );
}

fn alice_again(s: &Store) -> Result<Objects, ndn_refusal::Refused> {
    let signer = TestSigner::new(7, KEY);
    let own = signer.public();
    objects(s, Arc::new(signer), own)
}

/// A `Node` over an in-process face whose far end the test drives.
pub(crate) fn node() -> (Node, InProcFace) {
    let (face, handle) = InProcFace::new(FaceId(7), 64);
    (
        Node::from_connection(Arc::new(InProcConnection::new(handle))),
        face,
    )
}

/// P6: `bring` makes the value whole here, and then asks nobody for anything.
#[tokio::test]
async fn p6_the_pieces_are_brought_without_the_value() {
    let ((_ts, s), (_tt, t)) = (test_store(), test_store());
    let (a, b) = (alice(&s), alice(&t));
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    let draft = data_draft(&a, "big", &p, vec![8; 100_000]).await;
    let v = a.put(draft).await.unwrap();
    let (node_b, face) = node();
    let net = Net::new(node_b, Duration::from_secs(1));
    let serves = tokio::spawn(async move {
        while let Ok(i) = face.recv_bytes().await {
            let name = (*Interest::decode(i).unwrap().name).clone();
            let wire = s.ds().get(&name).or_else(|| s.fetch(&name).unwrap());
            face.send_bytes(wire.unwrap()).await.unwrap();
        }
    });
    b.bring(&v, &net).await.unwrap();
    serves.abort();
    assert_eq!(b.lacks(&v).unwrap(), None);
    b.bring(&v, &net).await.unwrap();
    let whole = Value::Plain(vec![8; 100_000].into());
    assert_eq!(b.value(&v, None).await.unwrap(), whole);
}

#[tokio::test]
async fn p6_damaged_piece_and_net_fetch() {
    let (ts, s) = test_store();
    let a = alice(&s);
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    let v = a
        .put(data_draft(&a, "big", &p, vec![8; 6000]).await)
        .await
        .unwrap();
    let chunk = s
        .held(&v.object_prefix())
        .into_iter()
        .find(|f| {
            let has = |w: &[u8]| f.components().iter().any(|c| c.value.as_ref() == w);
            has(b"piece") && !has(b"manifest")
        })
        .unwrap();
    ts.insert(
        chunk,
        DataBuilder::new(n("/junk"), b"junk").sign_digest_sha256(),
    );
    let e = a.value(&v, None).await.unwrap_err();
    assert!(
        is(&e, NextStep::FixLocal, 2),
        "a damaged piece offline is FixLocal 2: {e}"
    );

    // Net::fetch drops a reply of another Name or another digest, and stores nothing.
    let (node_a, face) = node();
    let net = Net::new(node_a, Duration::from_millis(300));
    let good = DataBuilder::new(n("/x/y"), b"good").sign_digest_sha256();
    let digest = sha256(&good);
    let replies = [
        DataBuilder::new(n("/x/other"), b"o").sign_digest_sha256(),
        DataBuilder::new(n("/x/y"), b"bad").sign_digest_sha256(),
    ];
    let far = tokio::spawn(async move {
        let mut asked = Vec::new();
        for _ in 0..2 {
            let i = face.recv_bytes().await.unwrap();
            asked.push((*Interest::decode(i).unwrap().name).clone());
            for r in &replies {
                face.send_bytes(r.clone()).await.unwrap();
            }
        }
        let i = face.recv_bytes().await.unwrap();
        asked.push((*Interest::decode(i).unwrap().name).clone());
        face.send_bytes(good.clone()).await.unwrap();
        asked
    });
    let len = ts.mem.len();
    for d in [Some(digest), None] {
        let asked = if d.is_some() { n("/x/y") } else { n("/x/z") };
        let e = net.fetch(&asked, d).await.unwrap_err();
        assert!(
            is(&e, NextStep::RetryLater, 2),
            "a wrong reply is dropped: {e}"
        );
    }
    let got = net.fetch(&n("/x/y"), Some(digest)).await.unwrap();
    assert_eq!(sha256(&got), digest, "the right reply is taken");
    let asked = far.await.unwrap();
    assert_eq!(
        asked[0],
        n("/x/y").append_implicit_digest(digest),
        "the Interest carries the digest"
    );
    assert_eq!(ts.mem.len(), len, "Net stores nothing");

    // serve answers by rule 4 and nothing for what it forgot.
    let (node_b, face_b) = node();
    let serving = Net::new(node_b, Duration::from_millis(300));
    let cancel = CancellationToken::new();
    let srv = {
        let (s, cancel) = (s.clone(), cancel.clone());
        tokio::spawn(async move { serving.serve(s, &n(WRITER), cancel).await })
    };
    let ask = |name: Name| {
        let face = &face_b;
        async move {
            let i = ndn_packet::encode::InterestBuilder::new(name).build();
            face.send_bytes(i).await.unwrap();
            tokio::time::timeout(Duration::from_millis(300), face.recv_bytes())
                .await
                .ok()
                .map(|r| r.unwrap())
        }
    };
    tokio::time::sleep(Duration::from_millis(20)).await;
    let wire = ask(p.name().clone()).await;
    assert_eq!(
        wire,
        s.fetch(p.name()).unwrap(),
        "serve answers the first copy for a bare Name"
    );
    s.forget(p.name(), Forget::Whole).unwrap();
    assert_eq!(
        ask(p.name().clone()).await,
        None,
        "serve answers nothing for what it forgot"
    );
    cancel.cancel();
    srv.await.unwrap().unwrap();
}

/// An own version is given to whoever asks once it is durable, and not at all while the disk
/// syncs nothing; what others signed and what is durable already waits for no sync.
#[tokio::test]
async fn no1_what_is_not_durable_is_not_given() {
    use ndn_sync::test_kit::{Disk, Life};
    let (disk, life) = (Arc::<Disk>::default(), Arc::<Life>::default());
    let s = Store::open(disk.mount(&life, false)).unwrap();
    let a = alice(&s);
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    let is_there = |v: &VersionName| disk.unsynced().iter().any(|x| x.has_prefix(v.name()));
    assert!(s.is_unsynced(p.name()) && is_there(&p));
    let (node, face) = node();
    let serving = Net::new(node, Duration::from_millis(300));
    let cancel = CancellationToken::new();
    let srv = {
        let (s, cancel) = (s.clone(), cancel.clone());
        tokio::spawn(async move { serving.serve(s, &n(WRITER), cancel).await })
    };
    let ask = async |v: &VersionName| {
        let i = ndn_packet::encode::InterestBuilder::new(v.name().clone()).build();
        face.send_bytes(i).await.unwrap();
        let got = tokio::time::timeout(Duration::from_millis(300), face.recv_bytes());
        got.await.ok().map(|r| r.unwrap())
    };
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(ask(&p).await.is_some());
    assert!(!is_there(&p) && !s.is_unsynced(p.name()), "synced first");
    // The positions reserved cover this one: nothing is synced for it.
    let d = data_draft(&a, "d", &p, b"d".to_vec()).await;
    a.put(d.clone()).await.unwrap();
    s.sync().unwrap();
    let v = a.put(d).await.unwrap();
    let next = data_draft(&a, "d", &p, b"e".to_vec()).await;
    life.fail_sync(true);
    assert_eq!(ask(&v).await, None);
    assert!(ask(&p).await.is_some(), "durable already");
    // The disk says such an error once: that a later sync ends well proves nothing.
    life.fail_sync(false);
    assert_eq!(ask(&v).await, None);
    for _ in 0..2 {
        let e = s.barrier().await.unwrap_err();
        assert!(is(&e, NextStep::FixLocal, 1), "{e}");
        assert!(e.why.contains("reopen"), "{e}");
    }
    let e = a.put(next).await.unwrap_err();
    assert!(is(&e, NextStep::FixLocal, 1), "{e}");
    cancel.cancel();
    srv.await.unwrap().unwrap();
    drop(a);
    let again = Store::open(disk.mount_after_kill(&life, false)).unwrap();
    again.barrier().await.unwrap();
}

/// The store says of every policy version stored since the last sync that it isn't durable,
/// whoever signed it and by whichever way it came; and gives nobody a held copy of what isn't.
#[tokio::test]
async fn no1_a_policy_version_of_others_is_unsynced_too() {
    let (_ts, theirs) = test_store();
    let bob = alice(&theirs);
    let p = bob.put(pol_draft(&bob, "p").await).await.unwrap();
    let d = data_draft(&bob, "d", &p, b"d".to_vec()).await;
    let v = bob.put(d).await.unwrap();
    let wire = |v: &VersionName| theirs.fetch(v.name()).unwrap().unwrap();
    let (_ts, s) = test_store();
    s.insert(wire(&v)).unwrap();
    assert!(!s.is_unsynced(v.name()), "data of others");
    s.insert(wire(&p)).unwrap();
    assert!(s.is_unsynced(p.name()));
    let device = n("/bob/phone");
    let copy = |v: &VersionName| {
        let name = [
            NameComponent::keyword(Bytes::from_static(b"held")),
            NameComponent::generic(Bytes::from_static(&[9; 8])),
            NameComponent::generic(v.name().encode_to_tlv()),
        ]
        .into_iter()
        .fold(device.clone(), Name::append_component);
        let ask = ndn_packet::encode::InterestBuilder::new(name).build();
        crate::held_answer(&s, &ndn_packet::Interest::decode(ask).unwrap())
    };
    assert!(copy(&v).is_some());
    assert!(copy(&p).is_none());
    s.insert(wire(&p)).unwrap();
    assert!(s.is_unsynced(p.name()), "the same again changes nothing");
    s.barrier().await.unwrap();
    assert!(!s.is_unsynced(p.name()));
    assert!(copy(&p).is_some());
}

/// A writer-signed envelope whose `O_BLOB` names a payload digest its own tree does not hold:
/// every piece checks against the root, and `value` still refuses it (the payload check is
/// made as the payload is joined, never skipped).
#[tokio::test]
async fn p7_value_refuses_a_payload_its_blob_does_not_name() {
    use crate::pieces::{PieceKind, piece_name, pieces_base};
    use crate::wire::Blob;
    let (_ts, s) = test_store();
    let a = alice(&s);
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    let oid = Oid {
        root: ObjectRoot([5; 16]),
        readable: vec![],
    };
    let prefix = crate::wire::object_prefix(&n("/bob/phone"), OBJ, &oid);
    let payload = vec![9u8; 5000];
    let claimed = sha256(b"another payload");
    let base = pieces_base(&prefix, &claimed);
    let mut pieces = Vec::new();
    let mut digests = Vec::new();
    for (i, c) in payload.chunks(crate::CHUNK).enumerate() {
        let w =
            DataBuilder::new(piece_name(&base, PieceKind::Chunk(i as u64)), c).sign_digest_sha256();
        digests.push(sha256(&w));
        pieces.push(w);
    }
    let root = DataBuilder::new(piece_name(&base, PieceKind::Manifest(0)), &digests.concat())
        .sign_digest_sha256();
    let blob = Blob {
        size: payload.len() as u64,
        payload: claimed,
        root: sha256(&root),
    };
    pieces.push(root);
    s.insert_many(pieces).unwrap();
    let o = Object {
        kind: 16,
        parents: vec![],
        policy: Some(p.name().clone()),
        signer: crate::key_digest(&TestSigner::new(7, KEY).public()),
        lane: 0,
        seq: 1,
        wprev: None,
        value: Carried::Plain(Body::Blob(blob)),
    };
    let content = encode_object(&o);
    let name = crate::wire::version_name(prefix, &content);
    let wire = TestSigner::new(8, "/bob/phone/KEY/k1").sign_now(DataBuilder::new(name, &content));
    let v = VersionName::parse((*Data::decode(wire.clone()).unwrap().name).clone()).unwrap();
    a.admit(wire).unwrap();
    let e = a.value(&v, None).await.unwrap_err();
    assert_eq!(
        reason(&e).0,
        NextStep::FixRequest,
        "a payload its O_BLOB does not name is refused: {e:?}"
    );
    assert!(e.why.contains("O_BLOB"), "{e:?}");
}

/// Names reach `Net` from versions, policies and members' lists others
/// wrote. One under `/localhost` or `/localhop` is this host's own: its
/// management answers there, and would take an ask signed by the device's
/// key for a command of the device. Neither fetch nor express sends it.
#[tokio::test]
async fn p8_net_asks_for_no_name_of_this_host() {
    let (node, face) = node();
    let net = Net::new(node, Duration::from_millis(100));
    for name in [
        "/localhost/nfd/rib/register/x",
        "/localhop/nfd/rib/register/x",
    ] {
        let name = n(name);
        let ask = ndn_packet::encode::InterestBuilder::new(name.clone()).build();
        for e in [
            net.fetch(&name, None).await.unwrap_err(),
            net.express(ask).await.unwrap_err(),
        ] {
            assert!(is(&e, NextStep::FixRequest, 2), "{name}: {e}");
        }
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(50), face.recv_bytes())
            .await
            .is_err(),
        "no Interest was sent"
    );
}

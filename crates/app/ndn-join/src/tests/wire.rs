//! jw1–jw4: the wire, the proof's binding, the sealing, and the frozen corpus.

use bytes::Bytes;
use ndn_packet::{Data, Interest, Name, NameComponent};
use ndn_pair_code::{Contact, ShortCode, keyed_fingerprint};
use ndn_refusal::{NextStep, Reason};
use ndn_tlv::TlvWriter;

use super::people::{Person, plain as n};
use crate::Role;
use crate::credentials::Opened;
use crate::keys::CodeKeys;
use crate::wire::*;

fn tlv(typ: u64, value: &[u8]) -> Bytes {
    let mut w = TlvWriter::new();
    w.write_tlv(typ, value);
    w.finish()
}

fn cat(parts: &[&[u8]]) -> Bytes {
    parts.concat().into()
}

fn packet(name: &str) -> Bytes {
    ndn_packet::encode::DataBuilder::new(n(name), b"x").sign_digest_sha256()
}

fn broken<T: std::fmt::Debug>(r: Result<T, Fault>) {
    assert!(matches!(r, Err(Fault::Broken(_))), "{r:?}");
}

const EVEN: u64 = 0x0892;
const ODD: u64 = 0x08F1;

#[test]
fn jw1_an_ask_s_parameters() {
    let ask = Ask {
        token: [7; 16],
        sealed: vec![1; 28].into(),
    };
    assert_eq!(Ask::decode(&ask.encode()).unwrap(), ask);
    let (token, sealed) = (tlv(J_TOKEN, &[7; 16]), tlv(J_SEALED, &[1; 28]));
    let of = |parts: &[&[u8]]| Ask::decode(&tlv(JOIN_ASK, &cat(parts)));
    assert_eq!(of(&[&token, &sealed]).unwrap(), ask);
    let more = tlv(EVEN, b"later");
    assert_eq!(of(&[&more, &token, &more, &sealed, &more]).unwrap(), ask);
    assert_eq!(
        of(&[&token, &sealed, &tlv(ODD, b"")]),
        Err(Fault::Unknown(ODD))
    );
    broken(of(&[&sealed, &token]));
    broken(of(&[&token, &token, &sealed]));
    broken(of(&[&token, &sealed, &sealed]));
    broken(of(&[&token]));
    broken(of(&[&sealed]));
    broken(of(&[&tlv(J_TOKEN, &[7; 15]), &sealed]));
    broken(of(&[&tlv(J_TOKEN, &[7; 17]), &sealed]));
    broken(of(&[&token, &tlv(J_SEALED, &[1; 27])]));
    broken(of(&[&token, &sealed, &[0xFD]]));
    broken(Ask::decode(&cat(&[&ask.encode(), &[0]])));
    broken(Ask::decode(&tlv(JOIN_ANSWER, &cat(&[&token, &sealed]))));
    broken(Ask::decode(&Bytes::new()));
}

#[test]
fn jw1_what_an_ask_seals() {
    let p = |i: usize| packet(&format!("/p/{i}"));
    let of = |k: usize| (0..k).map(p).collect::<Vec<Bytes>>();
    let body = AskBody {
        credentials: of(3),
        lineage: of(2),
        proof: p(9),
    };
    assert_eq!(AskBody::decode(body.encode()).unwrap(), body);
    let plain = AskBody {
        lineage: Vec::new(),
        ..body.clone()
    };
    assert_eq!(AskBody::decode(plain.encode()).unwrap(), plain);
    for (credentials, lineage, good) in [
        (1, 0, false),
        (2, 0, true),
        (CHAIN_MAX + 2, 16, true),
        (CHAIN_MAX + 3, 0, false),
        (2, 17, false),
    ] {
        let b = AskBody {
            credentials: of(credentials),
            lineage: of(lineage),
            proof: p(9),
        };
        assert_eq!(
            AskBody::decode(b.encode()).is_ok(),
            good,
            "{credentials} {lineage}"
        );
    }
    let (c, l) = (tlv(J_CREDENTIALS, &of(2).concat()), tlv(J_LINEAGE, &p(1)));
    let proof = tlv(J_PROOF, &p(9));
    let read = |parts: &[&[u8]]| AskBody::decode(cat(parts));
    assert!(read(&[&c, &tlv(EVEN, b""), &l, &proof]).is_ok());
    assert_eq!(
        read(&[&c, &proof, &tlv(ODD, b"")]),
        Err(Fault::Unknown(ODD))
    );
    broken(read(&[&l, &c, &proof]));
    broken(read(&[&c, &c, &proof]));
    broken(read(&[&c, &l]));
    broken(read(&[&proof]));
    broken(read(&[&c, &tlv(J_PROOF, &of(2).concat())]));
    broken(read(&[&c, &tlv(J_PROOF, b"")]));
    broken(read(&[&c, &tlv(J_LINEAGE, b""), &proof]));
    let half = p(1).slice(..p(1).len() - 1);
    broken(read(&[&c, &tlv(J_PROOF, &half)]));
    broken(read(&[&c, &tlv(J_PROOF, &tlv(0x05, b"x"))]));
    let long = [0; ndn_security::self_certifying::LINEAGE_OCTETS_MAX];
    let long = ndn_packet::encode::DataBuilder::new(n("/l"), &long).build();
    broken(read(&[&c, &tlv(J_LINEAGE, &long), &proof]));
}

#[test]
fn jw1_an_answer() {
    assert_eq!(
        decode_answer(&encode_answer(&[2; 28])).unwrap(),
        [2; 28][..]
    );
    broken(decode_answer(&encode_answer(&[2; 27])));
    broken(decode_answer(&tlv(JOIN_ANSWER, b"")));
    broken(decode_answer(&tlv(JOIN_ASK, &tlv(J_SEALED, &[2; 28]))));
    let version = n("/alice/32=pol/p/162=x");
    for role in [Role::Read, Role::Write] {
        let yes = Answer::In {
            role,
            version: version.clone(),
            credentials: vec![packet("/c")],
            lineage: vec![packet("/l")],
        };
        assert_eq!(Answer::decode(yes.encode()).unwrap(), yes);
    }
    let no = Answer::No(Reason::new(NextStep::RetryLater, 162));
    assert_eq!(Answer::decode(no.encode()).unwrap(), no);
    assert_eq!(no.encode(), tlv(J_RESULT, &[1, 162]));

    let (v, c) = (version.encode_to_tlv(), tlv(J_CREDENTIALS, &packet("/c")));
    let result = |b: &[&[u8]]| tlv(J_RESULT, &cat(b));
    let read = |parts: &[&[u8]]| Answer::decode(cat(parts));
    assert!(read(&[&result(&[&[0, 0, 1], &v]), &c]).is_ok());
    broken(read(&[&result(&[&[0, 0, 0], &v]), &c]));
    broken(read(&[&result(&[&[0, 0, 3], &v]), &c]));
    broken(read(&[&result(&[&[0, 0]]), &c]));
    broken(read(&[&result(&[&[0, 0, 1]]), &c]));
    broken(read(&[&result(&[&[0, 0, 1], &v, &[0]]), &c]));
    broken(read(&[&result(&[&[0, 0, 1], &v])]));
    broken(read(&[&c]));
    broken(read(&[&result(&[&[1]])]));
    broken(read(&[&result(&[&[1, 162, 1]])]));
    broken(read(&[&result(&[&[1, 162]]), &c]));
    assert_eq!(
        read(&[&result(&[&[1, 162]]), &tlv(ODD, b"")]),
        Err(Fault::Unknown(ODD))
    );
    let ten: Vec<u8> = (0..10).flat_map(|_| packet("/c")).collect();
    broken(read(&[
        &result(&[&[0, 0, 1], &v]),
        &tlv(J_CREDENTIALS, &ten),
    ]));
}

#[tokio::test]
async fn jw2_a_proof_is_of_one_ask() {
    for bob in [
        Person::named("/bob", &["member/phone"]).await,
        Person::proven(3, &["member/phone"]).await,
    ] {
        let (to, token) = (n("/alice/admin/laptop"), [7; 16]);
        let (shows, lineage) = (bob.shows("phone"), bob.lineage());
        let (enc, packets) = shows.split_last().unwrap();
        let opened = Opened::open(packets, &lineage).await.unwrap();
        let proof = |to: &Name, token: &[u8; 16], shows: &[Bytes], lineage: &[Bytes]| {
            bob.proof("phone", to, token, shows, lineage)
        };
        let good = proof(&to, &token, &shows, &lineage);
        let asker = opened.asker(&good, &to, &token, enc).await.unwrap();
        assert_eq!(asker.key, bob.device("phone").name);
        assert_eq!(asker.digest, bob.device("phone").digest());
        let older = vec![packet("/other/enc")];
        let shown = [packets, &older].concat();
        for bad in [
            proof(&n("/alice/admin/tablet"), &token, &shows, &lineage),
            proof(&to, &[8; 16], &shows, &lineage),
            proof(&to, &token, &shown, &lineage),
            proof(&to, &token, &shows, &older),
            // Another's key, and nobody's.
            Person::named("/dave", &["member/phone"])
                .await
                .proof("phone", &to, &token, &shows, &lineage),
            ndn_packet::encode::DataBuilder::new(
                (*Data::decode(good.clone()).unwrap().name).clone(),
                &[],
            )
            .sign_digest_sha256(),
        ] {
            assert_eq!(opened.asker(&bad, &to, &token, enc).await, None);
        }
        // The key signs for its own device alone.
        let bound = binding(&to, &token, &shows, &lineage);
        let other = proof_name(&bob.ns.clone().append("member").append("tv"), &bound);
        let moved = bob.device("phone").data(other, &[]);
        assert_eq!(opened.asker(&moved, &to, &token, enc).await, None);
    }
}

#[test]
fn jw3_nothing_opens_in_another_s_place() {
    let (d, e) = (n("/alice/admin/laptop"), n("/alice/admin/tablet"));
    let keys = CodeKeys::new(&[1; 16], &d);
    let (ask, asked) = (keys.seal_ask(b"ask"), n("/alice/admin/laptop/32=intro/2=a"));
    let answer = keys.seal_answer(b"answer", &asked);
    assert_eq!(keys.open_ask(&ask).unwrap(), "ask");
    assert_eq!(keys.open_answer(&answer, &asked).unwrap(), "answer");
    assert_ne!(ask, keys.seal_ask(b"ask"), "a fresh nonce each time");

    assert_eq!(keys.open_answer(&ask, &asked), None);
    assert_eq!(keys.open_ask(&answer), None);
    assert_eq!(
        keys.open_answer(&answer, &n("/alice/other/32=intro/2=a")),
        None
    );
    for other in [CodeKeys::new(&[2; 16], &d), CodeKeys::new(&[1; 16], &e)] {
        assert_eq!(other.open_ask(&ask), None);
        assert_eq!(other.open_answer(&answer, &asked), None);
    }
    let mut token = CodeKeys::new(&[1; 16], &d);
    token.token = [0; 16];
    assert_eq!(token.open_ask(&ask), None);
    for i in 0..ask.len() {
        let mut bent = ask.to_vec();
        bent[i] ^= 1;
        assert_eq!(keys.open_ask(&bent), None, "octet {i}");
    }
    assert_eq!(keys.open_ask(&ask[..27]), None);
}

fn unhex(s: &str) -> Bytes {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect::<Vec<u8>>()
        .into()
}

/// The ask and the answer were made without this crate, from the specification's text.
#[test]
fn jw4_the_frozen_ask_answer_and_code() {
    let secret: [u8; 16] = std::array::from_fn(|i| i as u8);
    let device = n("/alice/admin/laptop");
    let keys = CodeKeys::new(&secret, &device);
    assert_eq!(
        keys.token[..],
        unhex("d3feb6e03e8d909d3910a3a2eb633f89")[..]
    );
    let ask = Interest::decode(unhex(include_str!("../../tests/corpus/ask.hex"))).unwrap();
    let params = ask.app_parameters().unwrap();
    let sealed = Ask::decode(params).unwrap();
    assert_eq!(
        (sealed.token, sealed.encode()),
        (keys.token, params.clone())
    );
    let plain = keys.open_ask(&sealed.sealed).unwrap();
    let body = AskBody::decode(plain.clone()).unwrap();
    assert_eq!(body.encode(), plain);
    assert_eq!((body.credentials.len(), body.lineage.len()), (3, 1));
    let bound = binding(&device, &sealed.token, &body.credentials, &body.lineage);
    let proof = Data::decode(body.proof).unwrap();
    assert_eq!(*proof.name, proof_name(&n("/bob/member/phone"), &bound));

    let answer = Data::decode(unhex(include_str!("../../tests/corpus/answer.hex"))).unwrap();
    assert_eq!(answer.name, ask.name);
    let sealed = decode_answer(answer.content().unwrap()).unwrap();
    assert_eq!(encode_answer(&sealed), *answer.content().unwrap());
    let plain = keys.open_answer(&sealed, &ask.name).unwrap();
    let yes = Answer::decode(plain.clone()).unwrap();
    assert_eq!(yes.encode(), plain);
    let pid = n("/alice/32=pol").append([0x11; 16]).append("photos");
    let vd = NameComponent::new(162, Bytes::from_static(&[0x22; 32]));
    let Answer::In {
        role,
        version,
        credentials,
        lineage,
    } = yes
    else {
        panic!("{yes:?}");
    };
    assert_eq!((role, version), (Role::Write, pid.append_component(vd)));
    assert_eq!((credentials.len(), lineage.len()), (2, 0));

    let code = ShortCode {
        device,
        contact: Some(Contact::Address("192.0.2.7:4433".parse().unwrap())),
        secret,
        fingerprint: keyed_fingerprint(&secret, &[0x33; 32]).to_vec(),
    };
    let text = include_str!("../../tests/corpus/code.txt").trim();
    assert_eq!(code.encode().unwrap(), text);
    assert_eq!(ShortCode::parse(text, false).unwrap(), code);
}

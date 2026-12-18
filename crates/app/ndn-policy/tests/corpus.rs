//! c1: the frozen `POLICY` and `CUT` wire. A root body (scope, two writers, a keep) and a
//! change body (one writer left, a `P_REMOVE` with a `CUT` of two runs and a tip, its
//! `P_READMIT` with one `FROM`, a `P_CHECKPOINT`), compared byte for byte with
//! `tests/corpus/{root,change}.hex`.

use bytes::Bytes;
use ndn_packet::{Name, NameComponent};
use ndn_policy::{Checkpoint, Cut, FromPos, Keep, PolicyBody, PolicyId, Readmit, Removal, Tip};
use ndn_signer::StreamKey;

fn person(tag: u8) -> Name {
    "/user"
        .parse::<Name>()
        .unwrap()
        .append_component(NameComponent::new(161, Bytes::copy_from_slice(&[tag; 32])))
}

fn pid() -> Name {
    Name::from_components([
        NameComponent::generic(Bytes::from_static(&[0x11; 16])),
        NameComponent::generic(Bytes::from_static(b"photos")),
    ])
}

fn p() -> PolicyId {
    PolicyId {
        owner: person(0xA0),
        pid: pid(),
    }
}

fn root() -> PolicyBody {
    let mut writers = vec![person(0xB0), person(0xC0)];
    writers.sort();
    PolicyBody {
        scope: vec![Name::root()],
        writers,
        keep: Some(Keep {
            k: 2,
            validity_s: 86_400,
            disposable: false,
        }),
        ..PolicyBody::default()
    }
}

fn change() -> PolicyBody {
    let tip = person(0xB0)
        .append_component(NameComponent::new(32, Bytes::from_static(b"obj")))
        .append_component(NameComponent::generic(Bytes::from_static(&[0x22; 16])))
        .append_component(NameComponent::new(162, Bytes::from_static(&[0x33; 32])));
    PolicyBody {
        scope: vec![Name::root()],
        writers: vec![person(0xC0)],
        removes: vec![Removal {
            person: person(0xB0),
            rid: [0x44; 16],
            cuts: vec![Cut {
                stream: StreamKey {
                    key_digest: [0x55; 32],
                    pid: pid(),
                    lane: 1,
                },
                runs: vec![(1, 4), (6, 7)],
                tips: vec![Tip {
                    wseq: 7,
                    name: tip,
                    signed_digest: [0x66; 32],
                }],
            }],
        }],
        readmits: vec![Readmit {
            person: person(0xB0),
            rid: [0x44; 16],
            from: vec![FromPos {
                key_digest: [0x55; 32],
                lane: 1,
                wseq: 9,
            }],
        }],
        keep: root().keep,
        checkpoints: vec![Checkpoint {
            key_digest: [0x77; 32],
            bound_ms: 1_700_000_000_000,
        }],
        ..PolicyBody::default()
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[track_caller]
fn frozen(file: &str, body: &PolicyBody) {
    let wire = body.encode();
    assert_eq!(
        &PolicyBody::decode(&wire, &p()).unwrap(),
        body,
        "{file}: round trip"
    );
    let path = format!("{}/tests/corpus/{file}", env!("CARGO_MANIFEST_DIR"));
    let got = hex(&wire);
    let want =
        std::fs::read_to_string(&path).unwrap_or_else(|_| panic!("freeze {path} with:\n{got}"));
    assert_eq!(got, want.trim(), "{file} changed");
}

#[test]
fn c1_frozen_policy_wire() {
    frozen("root.hex", &root());
    frozen("change.hex", &change());
}

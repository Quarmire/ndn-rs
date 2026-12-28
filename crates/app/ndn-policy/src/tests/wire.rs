//! pw1–pw2: the `POLICY` and `CUT` wire.

use bytes::Bytes;
use ndn_object::{Draft, KIND_POL, ObjectRoot, Oid, Value};
use ndn_packet::{Name, NameComponent};
use ndn_refusal::NextStep;
use ndn_signer::StreamKey;
use ndn_tlv::TlvWriter;

use super::{Author, is, n, person};
use crate::wire::{P_CHECKPOINT, P_KEEP, P_READMIT, P_REMOVE, P_SCOPE, P_WRITER, POLICY};
use crate::{Checkpoint, Cut, FromPos, Keep, PolicyBody, PolicyId, Readmit, Removal, Tip, Unknown};

fn pid() -> Name {
    Name::from_components([NameComponent::generic(Bytes::from_static(&[7u8; 16]))])
}

fn owner() -> Name {
    person(0)
}

fn p() -> PolicyId {
    PolicyId {
        owner: owner(),
        pid: pid(),
    }
}

fn scope_all() -> Vec<Name> {
    vec![Name::root()]
}

fn stream(d: u8, lane: u16) -> StreamKey {
    StreamKey {
        key_digest: [d; 32],
        pid: pid(),
        lane,
    }
}

fn tip_name(i: u64) -> Name {
    person(1)
        .append_component(NameComponent::new(32, Bytes::from_static(b"obj")))
        .append_component(NameComponent::generic(Bytes::from_static(&[1u8; 16])))
        .append_component(NameComponent::new(
            162,
            Bytes::copy_from_slice(&[i as u8; 32]),
        ))
}

fn cut(d: u8, runs: Vec<(u64, u64)>, tips: Vec<u64>) -> Cut {
    Cut {
        stream: stream(d, 0),
        runs,
        tips: tips
            .into_iter()
            .map(|w| Tip {
                wseq: w,
                name: tip_name(w),
                signed_digest: [w as u8; 32],
            })
            .collect(),
    }
}

/// A body exercising every field: two writers, a removal with a cut, its readmit, a
/// keep, two checkpoint keys.
fn full() -> PolicyBody {
    let mut writers = vec![person(1), person(2), person(3)];
    writers.sort();
    PolicyBody {
        scope: scope_all(),
        writers: writers.into_iter().filter(|w| *w != person(3)).collect(),
        acl: Some(
            owner()
                .append_component(NameComponent::new(32, Bytes::from_static(b"acl")))
                .append_component(NameComponent::generic(Bytes::from_static(&[3u8; 16])))
                .append_component(NameComponent::new(162, Bytes::from_static(&[9u8; 32]))),
        ),
        removes: vec![Removal {
            person: person(3),
            rid: [5; 16],
            cuts: vec![cut(4, vec![(1, 3), (5, 9)], vec![3, 9])],
        }],
        readmits: vec![Readmit {
            person: person(3),
            rid: [5; 16],
            from: vec![FromPos {
                key_digest: [4; 32],
                lane: 0,
                wseq: 12,
            }],
        }],
        keep: Some(Keep {
            k: 2,
            validity_s: 3600,
            disposable: true,
        }),
        checkpoints: vec![
            Checkpoint {
                key_digest: [1; 32],
                bound_ms: 10,
            },
            Checkpoint {
                key_digest: [2; 32],
                bound_ms: 20,
            },
        ],
        unknown: Vec::new(),
    }
}

fn decode(b: &PolicyBody) -> Result<PolicyBody, ndn_refusal::Refused> {
    PolicyBody::decode(&b.encode(), &p())
}

#[track_caller]
fn refused(b: &PolicyBody, class: NextStep, k: u8, what: &str) {
    match decode(b) {
        Ok(_) => panic!("{what}: decoded"),
        Err(e) => assert!(is(&e, class, k), "{what}: {e:?}"),
    }
}

#[track_caller]
fn fine(b: &PolicyBody, what: &str) {
    let d = decode(b).unwrap_or_else(|e| panic!("{what}: {e:?}"));
    assert_eq!(&d, b, "{what}: round trip");
}

#[tokio::test]
async fn pw1_round_trip_inline_and_in_pieces_and_every_bound() {
    // Inline (a small body) and in pieces (a long one), through ndn-object.
    let o = Author::new(40, owner());
    let small = PolicyBody {
        scope: scope_all(),
        writers: vec![person(1)],
        ..PolicyBody::default()
    };
    let mut large = full();
    large.writers = (4..40).map(person).collect();
    large.writers.sort();
    for (b, inline) in [(small, true), (large.clone(), false)] {
        let wire = b.encode();
        assert_eq!(wire.len() <= 1024, inline, "the body's size");
        let oid = Oid {
            root: ObjectRoot([7; 16]),
            readable: Vec::new(),
        };
        let claim = o.claim(&oid.pid(), 0).await;
        let v = o
            .objects
            .put(Draft {
                oid: Some(oid),
                kind: KIND_POL,
                parents: Vec::new(),
                policy: None,
                claim,
                value: Value::Plain(wire.clone()),
                path: None,
            })
            .await
            .unwrap();
        let Value::Plain(back) = o.objects.value(&v, None).await.unwrap() else {
            panic!("plain")
        };
        assert_eq!(PolicyBody::decode(&back, &p()).unwrap(), b);
    }
    fine(&full(), "every field");
    // Unknown even fields are kept where they stood; unknown odd → Upgrade 32.
    let mut b = full();
    b.unknown = vec![
        Unknown {
            after: 0,
            typ: 0x08B4,
            value: Bytes::from_static(b"x"),
        },
        Unknown {
            after: 6,
            typ: 0x08AE,
            value: Bytes::new(),
        },
    ];
    fine(&b, "unknown even fields");
    let mut odd = full();
    odd.unknown = vec![Unknown {
        after: 1,
        typ: 0x08C3,
        value: Bytes::new(),
    }];
    refused(&odd, NextStep::Upgrade, 32, "unknown odd field");
    // A role other than writer (2).
    let mut w = TlvWriter::new();
    w.write_nested(POLICY, |w| {
        w.write_tlv(P_SCOPE, &[]);
        let mut v = person(1).encode_to_tlv().to_vec();
        v.push(3);
        w.write_tlv(P_WRITER, &v);
    });
    let e = PolicyBody::decode(&w.finish(), &p()).unwrap_err();
    assert!(is(&e, NextStep::Upgrade, 32), "role 3: {e:?}");

    // Every bound, at it and one past it.
    let bad = |what: &str, b: PolicyBody| refused(&b, NextStep::FixRequest, 36, what);
    let base = PolicyBody {
        scope: scope_all(),
        ..PolicyBody::default()
    };
    // P_SCOPE 1–64.
    bad(
        "no scope",
        PolicyBody {
            scope: Vec::new(),
            ..base.clone()
        },
    );
    let scopes = |k: usize| {
        let mut s: Vec<Name> = (0..k)
            .map(|i| {
                Name::from_components([NameComponent::generic(Bytes::copy_from_slice(
                    &[i as u8; 16],
                ))])
            })
            .collect();
        s.sort();
        s
    };
    fine(
        &PolicyBody {
            scope: scopes(64),
            ..base.clone()
        },
        "64 scopes",
    );
    bad(
        "65 scopes",
        PolicyBody {
            scope: scopes(65),
            ..base.clone()
        },
    );
    bad(
        "a scope that is not an oid prefix",
        PolicyBody {
            scope: vec![n("/not-a-root")],
            ..base.clone()
        },
    );
    // P_WRITER ≤ 1,024.
    let people = |k: usize| {
        let mut v: Vec<Name> = (1..=k).map(person).collect();
        v.sort();
        v
    };
    fine(
        &PolicyBody {
            writers: people(1024),
            ..base.clone()
        },
        "1,024 writers",
    );
    bad(
        "1,025 writers",
        PolicyBody {
            writers: people(1025),
            ..base.clone()
        },
    );
    // P_REMOVE ≤ 256, ≤ 64 cuts each; runs ≤ 1,024, tips ≤ 256.
    let removes = |k: usize, cuts: usize| -> Vec<Removal> {
        people(k)
            .into_iter()
            .map(|p| Removal {
                person: p,
                rid: [1; 16],
                cuts: (0..cuts)
                    .map(|i| cut(i as u8, vec![(1, 1)], vec![]))
                    .collect(),
            })
            .collect()
    };
    fine(
        &PolicyBody {
            removes: removes(256, 0),
            ..base.clone()
        },
        "256 removals",
    );
    bad(
        "257 removals",
        PolicyBody {
            removes: removes(257, 0),
            ..base.clone()
        },
    );
    fine(
        &PolicyBody {
            removes: removes(1, 64),
            ..base.clone()
        },
        "64 cuts",
    );
    bad(
        "65 cuts",
        PolicyBody {
            removes: removes(1, 65),
            ..base.clone()
        },
    );
    let with_cut = |c: Cut| PolicyBody {
        removes: vec![Removal {
            person: person(1),
            rid: [1; 16],
            cuts: vec![c],
        }],
        ..base.clone()
    };
    let runs = |k: u64| (0..k).map(|i| (2 * i + 1, 2 * i + 1)).collect::<Vec<_>>();
    fine(&with_cut(cut(1, runs(1024), vec![])), "1,024 runs");
    bad("1,025 runs", with_cut(cut(1, runs(1025), vec![])));
    let tips = |k: u64| (0..k).map(|i| 2 * i + 1).collect::<Vec<_>>();
    fine(&with_cut(cut(1, runs(256), tips(256))), "256 tips");
    bad("257 tips", with_cut(cut(1, runs(257), tips(257))));
    bad("a run from 0", with_cut(cut(1, vec![(0, 2)], vec![])));
    bad("an inverted run", with_cut(cut(1, vec![(3, 2)], vec![])));
    bad(
        "overlapping runs",
        with_cut(cut(1, vec![(1, 3), (3, 4)], vec![])),
    );
    bad(
        "descending runs",
        with_cut(cut(1, vec![(5, 6), (1, 2)], vec![])),
    );
    bad(
        "a tip outside the runs",
        with_cut(cut(1, vec![(1, 2)], vec![3])),
    );
    // P_READMIT ≤ 256, FROM ≤ 256.
    let readmitted = |k: usize, from: usize| {
        let r = removes(k, 0);
        PolicyBody {
            readmits: r
                .iter()
                .map(|e| Readmit {
                    person: e.person.clone(),
                    rid: e.rid,
                    from: (0..from)
                        .map(|i| FromPos {
                            key_digest: [i as u8; 32],
                            lane: 0,
                            wseq: 1,
                        })
                        .collect(),
                })
                .collect(),
            removes: r,
            ..base.clone()
        }
    };
    fine(&readmitted(256, 0), "256 readmits");
    bad("257 readmits", readmitted(257, 0));
    fine(&readmitted(1, 256), "256 FROM");
    bad("257 FROM", readmitted(1, 257));
    // P_KEEP: k 1–8, only flag bit 0.
    for (k, ok) in [(0u8, false), (1, true), (8, true), (9, false)] {
        let b = PolicyBody {
            keep: Some(Keep {
                k,
                validity_s: 1,
                disposable: false,
            }),
            ..base.clone()
        };
        if ok {
            fine(&b, "keep k");
        } else {
            bad("keep k out of 1–8", b);
        }
    }
    let mut w = TlvWriter::new();
    w.write_nested(POLICY, |w| {
        w.write_tlv(P_SCOPE, &[]);
        w.write_tlv(P_KEEP, &[1, 0, 0, 0, 1, 2]);
    });
    let e = PolicyBody::decode(&w.finish(), &p()).unwrap_err();
    assert!(is(&e, NextStep::FixRequest, 36), "keep flag bit 1: {e:?}");
    // P_CHECKPOINT ≤ 16.
    let cps = |k: usize| {
        (0..k)
            .map(|i| Checkpoint {
                key_digest: [i as u8; 32],
                bound_ms: 1,
            })
            .collect::<Vec<_>>()
    };
    fine(
        &PolicyBody {
            checkpoints: cps(16),
            ..base.clone()
        },
        "16 checkpoint keys",
    );
    // The wire limit: 1 MiB − 1,024 octets without P_CHECKPOINT, with up to 16 of them.
    let at_limit = |extra: usize| {
        let mut b = PolicyBody {
            checkpoints: cps(16),
            ..base.clone()
        };
        let core = b.core_len();
        b.unknown = vec![Unknown {
            after: 0,
            typ: 0x08B2,
            value: Bytes::from(vec![0u8; 0]),
        }];
        let pad = crate::wire::POLICY_CORE_MAX - b.core_len() + extra;
        let _ = core;
        // Grow the padding until the core length is exactly the target.
        let mut len = pad;
        loop {
            b.unknown[0].value = Bytes::from(vec![0u8; len]);
            let c = b.core_len();
            let want = crate::wire::POLICY_CORE_MAX + extra;
            if c == want {
                return b;
            }
            len = if c > want {
                len - (c - want)
            } else {
                len + (want - c)
            };
        }
    };
    fine(&at_limit(0), "exactly 1 MiB − 1,024 without checkpoints");
    bad("one octet over", at_limit(1));
    // Field order is the table's: P_CHECKPOINT after P_KEEP, P_SCOPE first.
    let mut w = TlvWriter::new();
    w.write_nested(POLICY, |w| {
        w.write_tlv(P_CHECKPOINT, &[0u8; 40]);
        w.write_tlv(P_SCOPE, &[]);
    });
    let e = PolicyBody::decode(&w.finish(), &p()).unwrap_err();
    assert!(is(&e, NextStep::FixRequest, 36), "order: {e:?}");
    // Trailing bytes.
    let mut wire = full().encode().to_vec();
    wire.push(0);
    let e = PolicyBody::decode(&Bytes::from(wire), &p()).unwrap_err();
    assert!(is(&e, NextStep::FixRequest, 36), "trailing: {e:?}");
}

#[tokio::test]
async fn pw2_owner_writer_and_entry_rules() {
    let bad = |what: &str, b: PolicyBody, k: u8| refused(&b, NextStep::FixRequest, k, what);
    let base = PolicyBody {
        scope: scope_all(),
        ..PolicyBody::default()
    };
    bad(
        "O in P_WRITER",
        PolicyBody {
            writers: vec![owner()],
            ..base.clone()
        },
        36,
    );
    bad(
        "O in P_REMOVE",
        PolicyBody {
            removes: vec![Removal {
                person: owner(),
                rid: [1; 16],
                cuts: Vec::new(),
            }],
            ..base.clone()
        },
        36,
    );
    let entry = Removal {
        person: person(1),
        rid: [1; 16],
        cuts: Vec::new(),
    };
    bad(
        "a writer with an unlifted entry",
        PolicyBody {
            writers: vec![person(1)],
            removes: vec![entry.clone()],
            ..base.clone()
        },
        36,
    );
    fine(
        &PolicyBody {
            writers: vec![person(1)],
            removes: vec![entry.clone()],
            readmits: vec![Readmit {
                person: person(1),
                rid: [1; 16],
                from: Vec::new(),
            }],
            ..base.clone()
        },
        "a writer whose entry is lifted",
    );
    let mut two = [person(1), person(2)];
    two.sort();
    let unsorted: Vec<Name> = two.iter().rev().cloned().collect();
    bad(
        "unsorted writers",
        PolicyBody {
            writers: unsorted,
            ..base.clone()
        },
        36,
    );
    bad(
        "duplicate writers",
        PolicyBody {
            writers: vec![person(1), person(1)],
            ..base.clone()
        },
        36,
    );
    bad(
        "duplicate (person, rid)",
        PolicyBody {
            removes: vec![entry.clone(), entry.clone()],
            ..base.clone()
        },
        36,
    );
    let cps = |k: usize| {
        (0..k)
            .map(|i| Checkpoint {
                key_digest: [i as u8; 32],
                bound_ms: 1,
            })
            .collect::<Vec<_>>()
    };
    bad(
        "17 P_CHECKPOINT",
        PolicyBody {
            checkpoints: cps(17),
            ..base.clone()
        },
        36,
    );
    bad(
        "duplicate P_CHECKPOINT",
        PolicyBody {
            checkpoints: vec![cps(1)[0], cps(1)[0]],
            ..base.clone()
        },
        36,
    );
    bad(
        "a readmit naming no entry",
        PolicyBody {
            removes: vec![entry.clone()],
            readmits: vec![Readmit {
                person: person(1),
                rid: [2; 16],
                from: Vec::new(),
            }],
            ..base.clone()
        },
        41,
    );
    // A readmit with an extra field (FROM not a multiple of 42 octets) is malformed.
    let mut w = TlvWriter::new();
    w.write_nested(POLICY, |w| {
        w.write_tlv(P_SCOPE, &[]);
        let mut v = person(1).encode_to_tlv().to_vec();
        v.extend_from_slice(&[1; 16]);
        w.write_tlv(P_REMOVE, &v);
        v.push(0);
        w.write_tlv(P_READMIT, &v);
    });
    let e = PolicyBody::decode(&w.finish(), &p()).unwrap_err();
    assert!(
        is(&e, NextStep::FixRequest, 36),
        "readmit extra octet: {e:?}"
    );

    // ndn-object's rules (FixRequest 5): a pol version with O_POLICY, a parent of another
    // oid, a pol parent under another W.
    let o = Author::new(41, owner());
    let oid = Oid {
        root: ObjectRoot([7; 16]),
        readable: Vec::new(),
    };
    let claim = o.claim(&oid.pid(), 0).await;
    let root = o
        .objects
        .put(Draft {
            oid: Some(oid.clone()),
            kind: KIND_POL,
            parents: Vec::new(),
            policy: None,
            claim: claim.clone(),
            value: Value::Plain(base.encode()),
            path: None,
        })
        .await
        .unwrap();
    let other = Oid {
        root: ObjectRoot([8; 16]),
        readable: Vec::new(),
    };
    let w5 = |e: ndn_refusal::Refused, what: &str| {
        assert!(is(&e, NextStep::FixRequest, 5), "{what}: {e:?}");
    };
    let raw = |kind: u64, parents: Vec<Name>, policy: Option<Name>, prefix: Name| {
        o.raw_envelope(prefix, kind, parents, policy, 0, 9, None, &base.encode())
    };
    let pol_prefix = |w: &Name, oid: &Oid| {
        Name::from_components(
            w.components()
                .iter()
                .cloned()
                .chain([NameComponent::new(32, Bytes::from_static(b"pol"))])
                .chain(oid.pid().components().iter().cloned()),
        )
    };
    let fresh = Author::new(42, owner());
    w5(
        fresh
            .objects
            .admit(raw(
                KIND_POL,
                Vec::new(),
                Some(root.name().clone()),
                pol_prefix(&owner(), &oid),
            ))
            .unwrap_err(),
        "a pol version with O_POLICY",
    );
    w5(
        fresh
            .objects
            .admit(raw(
                KIND_POL,
                vec![root.name().clone()],
                None,
                pol_prefix(&owner(), &other),
            ))
            .unwrap_err(),
        "a parent of another oid",
    );
    let stranger = person(9);
    let theirs = Author::new(43, stranger.clone());
    let e = fresh
        .objects
        .admit(theirs.raw_envelope(
            pol_prefix(&stranger, &oid),
            KIND_POL,
            vec![root.name().clone()],
            None,
            0,
            1,
            None,
            &base.encode(),
        ))
        .unwrap_err();
    w5(e, "a pol parent under another W");
}

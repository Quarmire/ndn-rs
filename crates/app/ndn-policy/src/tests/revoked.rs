//! pa62–pa65: what a revoked key's versions cost and when they count, from the security review
//! of `529639b0` (SHAPES-DATA-CORE §13.5, S1, S2, S4, S6).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use ndn_object::{KIND_ACL, KIND_KEY, KIND_POL, Oid, VersionName};
use ndn_packet::{Data, Name, NameComponent};
use ndn_refusal::NextStep::AskOwner;
use ndn_refusal::Refused;
use ndn_security::RecordBound;
use ndn_sync::DataStore;
use parking_lot::Mutex;

use super::judge::{S, setup};
use super::sealed::lid;
use super::world::*;
use super::{Raw, n, prefix, raw_by};
use crate::records::key;
use crate::{Admitted, Caps, Manifest, Policy, Revocation, RevocationSource, Signer};

/// What runs inside a source's answer.
type Meanwhile = Box<dyn FnOnce() + Send>;

/// A source that revokes `key` once `meanwhile` has run, inside the first answer it gives
/// after that was set: another thread admits a version between `recompute`'s list of the
/// policy's keys and its judging them.
struct Racing {
    key: [u8; 32],
    meanwhile: Mutex<Option<Meanwhile>>,
    revoked: AtomicBool,
    generation: AtomicU64,
}

impl RevocationSource for Racing {
    fn revocation(&self, signer: &Signer, _w: &Name) -> Result<Revocation, Refused> {
        let run = self.meanwhile.lock().take();
        if let Some(f) = run {
            f();
            self.revoked.store(true, Ordering::SeqCst);
        }
        Ok(
            if signer.key_digest == self.key && self.revoked.load(Ordering::SeqCst) {
                Revocation::Revoked {
                    cuts: Vec::new(),
                    exact: Vec::new(),
                }
            } else {
                Revocation::NotRevoked
            },
        )
    }
    fn generation(&self, _key_digest: &[u8; 32]) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }
    fn manifest(&self, _w: &Name) -> Result<Manifest, Refused> {
        Ok(Vec::new())
    }
    fn manifest_generation(&self) -> u64 {
        0
    }
}

/// S1: a `pol` version whose key `recompute` first sees after it listed the policy's keys is
/// judged by that key's revocation, in that pass and in the next.
#[tokio::test]
async fn pa62_a_key_first_seen_while_authority_is_computed_is_asked_about() {
    let s = setup().await;
    let source = Arc::new(Racing {
        key: s.pp.k1.digest(),
        meanwhile: Mutex::new(None),
        revoked: AtomicBool::new(false),
        generation: AtomicU64::new(0),
    });
    let d = Device::with_sources(
        &s.pp,
        &s.pp.k3,
        vec![Arc::clone(&source) as Arc<dyn RevocationSource>],
    )
    .await;
    d.take(&[s.pv_wire()]).await;
    assert_eq!(
        d.policy.policy_heads(&s.p).await.unwrap(),
        vec![s.pv.clone()]
    );
    let thief = Pen::new(&s.pp.k1);
    let (pt, ptw) = thief
        .pol(
            &oid(&n("/o"), "photos"),
            vec![s.pv.clone()],
            &body(&[&s.pp.bob, &s.pp.mallory]),
        )
        .await;
    let other = Policy {
        inner: Arc::clone(&d.policy.inner),
    };
    *source.meanwhile.lock() = Some(Box::new(move || {
        std::thread::spawn(move || {
            let a = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(other.admit(ptw))
                .unwrap();
            assert!(matches!(a, Admitted::Stored(_)), "{a:?}");
        })
        .join()
        .unwrap();
    }));
    source.generation.fetch_add(1, Ordering::SeqCst);
    for pass in ["that pass", "the next"] {
        assert_eq!(
            d.policy.policy_heads(&s.p).await.unwrap(),
            vec![s.pv.clone()],
            "not in force after {pass}"
        );
        refused(&d.judge(&pt).await, AskOwner, 38);
    }
    assert!(source.meanwhile.lock().is_none(), "the race was run");
}

/// Copy `i` of the version `r` describes, signed by `k` (the same Name, other octets).
pub(crate) fn copy(k: &Key, r: &Raw, i: u64) -> Bytes {
    raw_by(r, |b| {
        k.signer().sign_now(b.freshness(Duration::from_secs(i)))
    })
}

pub(crate) fn version(w: &Bytes) -> VersionName {
    VersionName::parse((*Data::decode(w.clone()).unwrap().name).clone()).unwrap()
}

fn full_of(w: &Bytes) -> Name {
    let d = Data::decode(w.clone()).unwrap();
    (*d.name)
        .clone()
        .append_implicit_digest(d.implicit_digest())
}

/// `k`'s version number `seq` of `kind` at `oid` under `pv`, for `copy`.
fn by(k: &Key, s: &S, kw: &'static [u8], kind: u64, oid: &Oid, seq: u64) -> Raw {
    let pol = kind == KIND_POL;
    Raw {
        prefix: prefix(&n("/o"), kw, oid),
        kind,
        parents: if pol {
            vec![s.pv.name().clone()]
        } else {
            Vec::new()
        },
        policy: (!pol).then(|| s.pv.name().clone()),
        digest: k.digest(),
        lane: 0,
        seq,
        wprev: None,
        value: if pol {
            body(&[&s.pp.carol]).encode().to_vec()
        } else {
            b"v".to_vec()
        },
    }
}

/// S2: once a cut-listed `pol` or `acl` version's body is held, a further copy by the
/// revoked key is taken only if the cut lists that very copy.
#[tokio::test]
async fn pa63_further_copies_of_a_listed_version_cost_nothing() {
    let s = setup().await;
    let k = &s.pp.k1;
    let raws = [
        by(k, &s, b"pol", KIND_POL, &oid(&n("/o"), "photos"), 1),
        by(k, &s, b"acl", KIND_ACL, &lid(&s.p), 2),
    ];
    s.d.take(&[s.pv_wire()]).await;
    let mut listed = Vec::new();
    for r in &raws {
        s.d.take(&[copy(k, r, 0)]).await;
        listed.extend([full_of(&copy(k, r, 0)), full_of(&copy(k, r, 1))]);
    }
    s.d.adopt(revoking(&s.pp.o_root, 2, k, &listed));
    s.d.policy.policy_heads(&s.p).await.unwrap();
    for r in &raws {
        let v = version(&copy(k, r, 0));
        let idx = key("idx", Some(v.name()));
        let copies = || s.d.objects.store().copies(v.name()).unwrap().len();
        assert_eq!(copies(), 1, "{}: listed, its body is kept", v.name());
        let (size, writes) = (s.d.records.get(&idx).unwrap().len(), s.d.records.writes());
        for i in 2..1_002 {
            let a = s.d.admit(&copy(k, r, i)).await.unwrap();
            assert_eq!(a, Admitted::Tombstoned(v.clone()), "copy {i}");
        }
        assert_eq!(s.d.records.get(&idx).unwrap().len(), size, "{}", v.name());
        assert_eq!(s.d.records.writes(), writes, "{}: no record", v.name());
        assert_eq!(copies(), 1, "{}: no copy", v.name());
        let a = s.d.admit(&copy(k, r, 1)).await.unwrap();
        assert!(matches!(a, Admitted::Stored(_)), "the other listed copy");
        assert_eq!(copies(), 2);
    }
}

/// The oid of a key packet of `p`'s list for list version digest and tag `i`.
fn packet_oid(s: &S, i: u8) -> Oid {
    Oid {
        root: lid(&s.p).root,
        readable: vec![
            NameComponent::generic(Bytes::from(vec![i; 32])),
            NameComponent::generic(Bytes::from(vec![i; 16])),
        ],
    }
}

/// S4: past the tombstone cap, a revoked key's list version or key packet is refused as
/// revoked, not asked for again.
#[tokio::test]
async fn pa64_a_revoked_key_s_verified_name_is_refused() {
    let s = setup().await;
    let k = &s.pp.k1;
    s.d.policy.set_caps(Caps {
        tombs_per_key: 2,
        ..Caps::DEFAULT
    });
    s.d.adopt(revoking(&s.pp.o_root, 2, k, &[]));
    s.d.take(&[s.pv_wire()]).await;
    for (kw, kind) in [(&b"acl"[..], KIND_ACL), (b"key", KIND_KEY)] {
        let mut last = None;
        for i in 1..=3u8 {
            let o = if kind == KIND_ACL {
                lid(&s.p)
            } else {
                packet_oid(&s, i)
            };
            let w = copy(k, &by(k, &s, kw, kind, &o, u64::from(i)), 0);
            last = Some((version(&w), s.d.admit(&w).await.unwrap(), w));
        }
        let (v, a, w) = last.unwrap();
        assert_eq!(a, Admitted::Verified(v.clone()));
        for _ in 0..3 {
            refused(&s.d.judge(&v).await, AskOwner, 38);
        }
        // The caller that fetches it again learns the same.
        assert_eq!(s.d.admit(&w).await.unwrap(), Admitted::Verified(v.clone()));
        refused(&s.d.judge(&v).await, AskOwner, 38);
    }
}

/// S6: which of a marked key's list versions were recorded before its mark is asked once
/// for the key, whatever the number of its lists. A device that can't restate them keeps none
/// of the later ones; one that can keeps what it held until its run is done, and none after.
#[tokio::test]
async fn pa65_a_marked_key_s_record_is_read_once() {
    let mut s = setup().await;
    s.d = Device::new(&s.pp, &s.pp.alice).await;
    let own = Device::new(&s.pp, &s.pp.k3).await;
    let k = &s.pp.k1;
    let lists: Vec<Bytes> = (1..=1_000)
        .map(|i| copy(k, &by(k, &s, b"acl", KIND_ACL, &lid(&s.p), i), 0))
        .collect();
    s.d.take(&[s.pv_wire()]).await;
    let (before, after) = lists.split_at(500);
    s.d.take(before).await;
    set_clock(5_000);
    s.d.take(after).await;
    s.d.mark(k, 4_000);
    let calls = s.d.recorded_calls.load(Ordering::SeqCst);
    s.d.policy.policy_heads(&s.p).await.unwrap();
    assert_eq!(
        s.d.policy.tombstones_of(&k.digest(), KIND_ACL),
        500,
        "those recorded after the mark"
    );
    s.d.take(&lists).await;
    assert_eq!(s.d.recorded_calls.load(Ordering::SeqCst), calls + 1);

    set_clock(1_000);
    own.take(&[s.pv_wire()]).await;
    own.take(before).await;
    set_clock(5_000);
    own.take(after).await;
    own.mark(k, 4_000);
    own.policy.policy_heads(&s.p).await.unwrap();
    let dropped = || own.policy.tombstones_of(&k.digest(), KIND_ACL);
    assert_eq!(dropped(), 0);
    let bound = RecordBound {
        held_before_ms: Some(4_000),
    };
    let claim = own.claim(&s.p.pid).await;
    let run = [(k.digest(), bound)];
    own.policy.ratify(&claim, &s.p, &run).await.unwrap();
    own.policy.reissued(&[k.digest()]).unwrap();
    own.policy.policy_heads(&s.p).await.unwrap();
    assert_eq!(dropped(), 500, "those recorded after the mark");
}

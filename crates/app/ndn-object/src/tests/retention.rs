//! or1–or3 (§13.4): `KeepPolicy::Heads`, holders, `reserve_sealed_root`, rule 4's read order.

use std::sync::atomic::AtomicUsize;
use std::sync::{Mutex, OnceLock};

use super::*;
use crate::wire::sha256;
use crate::{Forgotten, KeepPolicy, pieces_base};

fn sealed_value() -> Value {
    Value::Sealed {
        acl: n("/alice/acl"),
        ct: Bytes::from_static(b"ciphertext"),
    }
}

/// or1: `Heads` survives reopen and forgets nothing by itself; `forget_value_held_by` makes
/// `fetch` answer `Forgotten` with the holders.
#[tokio::test]
async fn or1_heads_and_forgotten_holders() {
    let (ts, s) = test_store();
    s.set_retention(KeepPolicy::Heads).unwrap();
    let a = alice(&s);
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    let v = a
        .put(data_draft(&a, "big", &p, vec![4u8; 5000]).await)
        .await
        .unwrap();
    let mut d2 = data_draft(&a, "big", &p, vec![5u8; 5000]).await;
    d2.parents = vec![v.clone()];
    let v2 = a.put(d2).await.unwrap();
    let base = pieces_base(&v.object_prefix(), &sha256(&[4u8; 5000]));
    let pieces = s.held(&base);
    assert!(pieces.len() >= 3);
    drop(a);

    let s = Store::open(ts.clone() as Arc<dyn DataStore>).unwrap();
    assert_eq!(s.retention(), KeepPolicy::Heads, "Heads survives reopen");
    assert_eq!(s.held(&base), pieces, "nothing is forgotten by itself");
    assert!(s.fetch(v.name()).unwrap().is_some());
    assert!(s.fetch(v2.name()).unwrap().is_some());

    let holders = vec![n("/bob/phone"), n("/carol/tablet")];
    s.forget_value_held_by(v.name(), &holders).unwrap();
    assert!(s.fetch(v.name()).unwrap().is_some(), "the envelope stays");
    let e = s.fetch(&pieces[0]).unwrap_err();
    assert!(is(&e, NextStep::RetryLater, 1), "a piece is Forgotten: {e}");
    assert!(
        e.why.contains("/bob/phone"),
        "the why names the holders: {e}"
    );
    assert_eq!(
        s.forgotten(&pieces[0]).unwrap(),
        Some(Forgotten {
            name: pieces[0].clone(),
            holders: holders.clone(),
        })
    );
    let env = s.copies(v.name()).unwrap()[0];
    let full = v.name().clone().append_implicit_digest(env);
    assert_eq!(s.forgotten(&full).unwrap().unwrap().holders, holders);

    // Forgotten by hand: no holders.
    s.forget(v2.name(), crate::Forget::Whole).unwrap();
    let full2 = v2
        .name()
        .clone()
        .append_implicit_digest(s.listed(v2.name()).unwrap()[0]);
    assert_eq!(s.forgotten(&full2).unwrap().unwrap().holders, vec![]);
}

/// or2: a reserved root takes one parentless sealed `put`; anything else is `FixRequest` 6.
#[tokio::test]
async fn or2_reserved_sealed_root() {
    let (_ts, s) = test_store();
    let a = alice(&s);
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    let root = a.reserve_sealed_root().unwrap();
    let draft = |root| {
        let a = &a;
        let p = &p;
        async move {
            let mut d = data_draft(a, "x", p, vec![]).await;
            d.oid = Some(Oid {
                root,
                readable: vec![],
            });
            d.value = sealed_value();
            d
        }
    };
    let v = a.put(draft(root).await).await.unwrap();
    assert_eq!(v.root(), root);
    let e = a.put(draft(root).await).await.unwrap_err();
    assert!(is(&e, NextStep::FixRequest, 6), "the same root twice: {e}");
    let e = a.put(draft(ObjectRoot([4; 16])).await).await.unwrap_err();
    assert!(is(&e, NextStep::FixRequest, 6), "an unreserved root: {e}");

    let mut next = data_draft(&a, "x", &p, vec![]).await;
    next.oid = None;
    next.parents = vec![v.clone()];
    next.value = sealed_value();
    assert_eq!(
        a.put(next).await.unwrap().root(),
        root,
        "a continuation keeps it"
    );
}

/// What the hook runs inside `fetch`.
#[derive(Clone)]
enum Op {
    Forget(Name),
    Insert(Bytes),
}

/// A `MemoryStore` that runs one [`Op`] on its `Store` just before the `at`-th read made
/// outside the store's write lock.
#[derive(Default)]
struct Hooked {
    mem: MemoryStore,
    store: OnceLock<Store>,
    at: AtomicUsize,
    op: Mutex<Option<Op>>,
}

impl Hooked {
    fn arm(&self, at: usize, op: Op) {
        self.at.store(at, Ordering::SeqCst);
        *self.op.lock().unwrap() = Some(op);
    }

    fn disarm(&self) -> bool {
        self.op.lock().unwrap().take().is_some()
    }
}

impl DataStore for Hooked {
    fn insert(&self, name: Name, wire: Bytes) {
        self.mem.insert(name, wire)
    }
    fn get(&self, name: &Name) -> Option<Bytes> {
        if let Some(s) = self.store.get()
            && !s.writing()
        {
            let fire = {
                let mut op = self.op.lock().unwrap();
                if op.is_some() && self.at.fetch_sub(1, Ordering::SeqCst) == 0 {
                    op.take()
                } else {
                    None
                }
            };
            match fire {
                Some(Op::Forget(n)) => s.forget(&n, crate::Forget::Whole).unwrap(),
                Some(Op::Insert(w)) => {
                    s.insert(w).unwrap();
                }
                None => {}
            }
        }
        self.mem.get(name)
    }
    fn scan_under(&self, prefix: &Name, limit: usize) -> Vec<(Name, Bytes)> {
        self.mem.scan_under(prefix, limit)
    }
    fn remove(&self, name: &Name) {
        self.mem.remove(name)
    }
    fn apply(&self, ops: Vec<StoreOp>) {
        self.mem.apply(ops)
    }
    fn sync(&self) -> std::io::Result<()> {
        Ok(())
    }
}

fn hooked() -> (Arc<Hooked>, Store) {
    let h = Arc::new(Hooked::default());
    let s = Store::open(h.clone() as Arc<dyn DataStore>).unwrap();
    h.store.set(s.clone()).unwrap_or_else(|_| unreachable!());
    (h, s)
}

/// A fetch answer: the octets, or `Forgotten`; anything else fails the test.
fn answer(r: Result<Option<Bytes>, Refused>, wire: &Bytes, what: &str) -> bool {
    match r {
        Ok(Some(w)) => {
            assert_eq!(&w, wire, "{what}: other octets");
            true
        }
        Err(e) if is(&e, NextStep::RetryLater, 1) => false,
        other => panic!("{what}: {other:?}, not the octets or Forgotten"),
    }
}

/// or3: `forget`, and an `insert` of the same octets, between `fetch`'s reads at every point
/// answer the octets or `Forgotten`; 1,000 random interleavings end in a serial state.
#[test]
fn or3_fetch_races_forget_and_reinsert() {
    let bare = n("/fng/v");
    let wire = DataBuilder::new(bare.clone(), b"octets").sign_digest_sha256();
    let full = bare.clone().append_implicit_digest(sha256(&wire));
    for name in [&bare, &full] {
        for at in 0..6 {
            let (h, s) = hooked();
            s.insert(wire.clone()).unwrap();
            h.arm(at, Op::Forget(bare.clone()));
            answer(s.fetch(name), &wire, &format!("forget at {at} of {name}"));
            let fired = !h.disarm();
            if fired {
                assert!(!answer(s.fetch(name), &wire, "after"), "forgotten after");
            }
            h.arm(at, Op::Insert(wire.clone()));
            answer(s.fetch(name), &wire, &format!("insert at {at} of {name}"));
            let fired = !h.disarm();
            if fired {
                assert!(answer(s.fetch(name), &wire, "after"), "held after");
            }
        }
    }

    // Random interleavings against a serial model.
    let (h, s) = hooked();
    s.insert(wire.clone()).unwrap();
    let mut held = true;
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = |m: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % m
    };
    for i in 0..1000 {
        let name = if next(2) == 0 { &bare } else { &full };
        let op = match next(2) {
            0 => Op::Forget(bare.clone()),
            _ => Op::Insert(wire.clone()),
        };
        h.arm(next(6) as usize, op.clone());
        let before = held;
        let got = answer(s.fetch(name), &wire, &format!("interleaving {i}"));
        let fired = !h.disarm();
        let after = if fired {
            matches!(op, Op::Insert(_))
        } else {
            held
        };
        assert!(
            got == before || got == after,
            "interleaving {i}: an answer of no serial order"
        );
        held = after;
        assert_eq!(
            answer(s.fetch(name), &wire, "serial"),
            held,
            "interleaving {i}: not a serial state"
        );
        assert_eq!(s.forgotten(&full).unwrap().is_some(), !held);
        assert_eq!(s.copies(&bare).unwrap().len(), usize::from(held));
    }
}

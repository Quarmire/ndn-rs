//! lc1–lc8: the writer ledger across kills and power loss (SHAPES-DATA-CORE §13.3, L2–L8).

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use bytes::Bytes;
use ndn_packet::Name;
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_refusal::{NextStep, Refused};
use ndn_signer::{BoxFuture, Claim, PacketSigner, StreamKey, StreamLedger};
use ndn_sync::{DataStore, MemoryStore, StoreOp};

use super::ledger::{A, B, alice_key, claim, open, version};
use super::*;
use crate::wire::decode_object;

/// A store that dies at its `cut`-th write or sync (later writes are lost, syncs fail), and
/// keeps apart what a kill -9 leaves (every write that returned) and what a power loss leaves
/// (what a returned sync covered).
pub(crate) struct CrashStore {
    mem: MemoryStore,
    durable: MemoryStore,
    unsynced: std::sync::Mutex<Vec<StoreOp>>,
    ops: AtomicU64,
    cut: AtomicU64,
    dead: AtomicBool,
}

impl CrashStore {
    pub(crate) fn new(from: &[(Name, Bytes)]) -> Arc<Self> {
        let s = CrashStore {
            mem: MemoryStore::new(),
            durable: MemoryStore::new(),
            unsynced: std::sync::Mutex::new(Vec::new()),
            ops: AtomicU64::new(0),
            cut: AtomicU64::new(u64::MAX),
            dead: AtomicBool::new(false),
        };
        for (k, v) in from {
            s.mem.insert(k.clone(), v.clone());
            s.durable.insert(k.clone(), v.clone());
        }
        Arc::new(s)
    }

    /// Die `k` writes or syncs from now.
    pub(crate) fn arm(&self, k: u64) {
        self.cut.store(
            self.ops.load(Ordering::SeqCst).saturating_add(k),
            Ordering::SeqCst,
        );
    }

    pub(crate) fn ops(&self) -> u64 {
        self.ops.load(Ordering::SeqCst)
    }

    fn step(&self) -> bool {
        if self.dead.load(Ordering::SeqCst) {
            return false;
        }
        if self.ops.fetch_add(1, Ordering::SeqCst) >= self.cut.load(Ordering::SeqCst) {
            self.dead.store(true, Ordering::SeqCst);
            return false;
        }
        true
    }

    fn all(m: &MemoryStore) -> Vec<(Name, Bytes)> {
        m.scan_under(&Name::root(), 0)
    }

    /// What a kill -9 leaves.
    pub(crate) fn killed(&self) -> Vec<(Name, Bytes)> {
        Self::all(&self.mem)
    }

    /// What a power loss leaves.
    pub(crate) fn power_lost(&self) -> Vec<(Name, Bytes)> {
        Self::all(&self.durable)
    }
}

impl DataStore for CrashStore {
    fn insert(&self, name: Name, wire: Bytes) {
        self.apply(vec![StoreOp::Insert(name, wire)]);
    }
    fn get(&self, name: &Name) -> Option<Bytes> {
        self.mem.get(name)
    }
    fn find_under(&self, prefix: &Name) -> Option<Bytes> {
        self.mem.find_under(prefix)
    }
    fn scan_under(&self, prefix: &Name, limit: usize) -> Vec<(Name, Bytes)> {
        self.mem.scan_under(prefix, limit)
    }
    fn remove(&self, name: &Name) {
        self.apply(vec![StoreOp::Remove(name.clone())]);
    }
    fn apply(&self, ops: Vec<StoreOp>) {
        if self.step() {
            self.unsynced.lock().unwrap().extend(ops.iter().cloned());
            self.mem.apply(ops);
        }
    }
    fn sync(&self) -> std::io::Result<()> {
        if !self.step() {
            return Err(std::io::Error::other("killed"));
        }
        let ops = std::mem::take(&mut *self.unsynced.lock().unwrap());
        self.durable.apply(ops);
        Ok(())
    }
    fn sync_is_immediate(&self) -> bool {
        true
    }
}

fn store_of(cs: &Arc<CrashStore>) -> Store {
    Store::open(cs.clone() as Arc<dyn DataStore>).unwrap()
}

/// A signer that keeps every Data it signed.
struct Recording {
    inner: TestSigner,
    signed: std::sync::Mutex<Vec<Bytes>>,
}

impl PacketSigner for Recording {
    fn key(&self) -> &Name {
        self.inner.key()
    }
    fn sign<'a>(&'a self, data: DataBuilder) -> BoxFuture<'a, Result<Bytes, Refused>> {
        let w = self.inner.sign_now(data);
        self.signed.lock().unwrap().push(w.clone());
        Box::pin(async move { Ok(w) })
    }
    fn sign_many<'a>(
        &'a self,
        data: Vec<DataBuilder>,
    ) -> BoxFuture<'a, Result<Vec<Bytes>, Refused>> {
        let ws: Vec<Bytes> = data.into_iter().map(|b| self.inner.sign_now(b)).collect();
        self.signed.lock().unwrap().extend(ws.iter().cloned());
        Box::pin(async move { Ok(ws) })
    }
    fn sign_interest<'a>(&'a self, i: InterestBuilder) -> BoxFuture<'a, Result<Bytes, Refused>> {
        self.inner.sign_interest(i)
    }
}

/// (lane, seq) → the Names signed there.
fn positions(wires: &[Bytes]) -> HashMap<(u16, u64), Vec<Name>> {
    let mut out: HashMap<(u16, u64), Vec<Name>> = HashMap::new();
    for w in wires {
        let d = ndn_packet::Data::decode(w.clone()).unwrap();
        let o = decode_object(d.content().unwrap()).unwrap();
        let names = out.entry((o.lane, o.seq)).or_default();
        if !names.contains(&d.name) {
            names.push((*d.name).clone());
        }
    }
    out
}

#[tokio::test]
async fn lc1_a_kill_at_every_op_of_claim_and_reserve() {
    let script = |cs: Arc<CrashStore>| async move {
        let l = open(&store_of(&cs));
        let mut issued = Vec::new();
        let Ok(c) = l
            .claim(alice_key_digest(), &super::ledger::pid("p"), A)
            .await
        else {
            return issued;
        };
        for n in [3, 5, 64, 1] {
            match l.reserve(&c, n).await {
                Ok(r) => issued.extend(r.first..r.first + u64::from(n)),
                Err(_) => break,
            }
        }
        issued
    };
    let dry = CrashStore::new(&[]);
    script(dry.clone()).await;
    let total = dry.ops();
    for k in 0..=total {
        let cs = CrashStore::new(&[]);
        cs.arm(k);
        let issued = script(cs.clone()).await;
        let again = CrashStore::new(&cs.killed());
        let l = open(&store_of(&again));
        let c = claim(&l, "p", A).await;
        let r = l.reserve(&c, 1).await.unwrap();
        assert!(
            issued.iter().all(|&w| w < r.first),
            "cut {k}: {} reissued after {issued:?}",
            r.first
        );
    }
}

fn alice_key_digest() -> [u8; 32] {
    super::ledger::digest()
}

#[tokio::test]
async fn lc2_a_kill_between_signed_and_the_store_apply() {
    let script = |cs: Arc<CrashStore>, cut: Option<u64>| async move {
        let s = store_of(&cs);
        let o = Objects::open(
            Arc::new(open(&s)),
            n(WRITER),
            Arc::new(alice_key()),
            alice_key().public(),
        )
        .unwrap();
        let p = o.put(pol_draft(&o, "p").await).await.unwrap();
        let mut ds = Vec::new();
        for id in ["a", "b", "c"] {
            ds.push(data_draft(&o, id, &p, vec![1]).await);
        }
        let before = cs.ops();
        if let Some(k) = cut {
            cs.arm(k);
        }
        let vs = o.put_many(ds).await;
        (p, vs, cs.ops() - before)
    };
    let dry = CrashStore::new(&[]);
    let (_, vs, used) = script(dry, None).await;
    let names = vs.unwrap();
    // The store apply is the put_many's last write: die there.
    let cs = CrashStore::new(&[]);
    let (p, _, _) = script(cs.clone(), Some(used - 1)).await;
    let killed = cs.killed();
    let s0 = Store::open(Arc::new({
        let m = MemoryStore::new();
        for (k, v) in &killed {
            m.insert(k.clone(), v.clone());
        }
        m
    }) as Arc<dyn DataStore>)
    .unwrap();
    assert!(
        names.iter().all(|v| s0.fetch(v.name()).unwrap().is_none()),
        "the kill came before the versions were stored"
    );

    // A new process.
    let again = CrashStore::new(&killed);
    let s = store_of(&again);
    let o = Objects::open(
        Arc::new(open(&s)),
        n(WRITER),
        Arc::new(alice_key()),
        alice_key().public(),
    )
    .unwrap();
    for v in &names {
        assert!(
            s.fetch(v.name()).unwrap().is_some(),
            "{} re-inserted",
            v.name()
        );
    }
    assert!(o.ledger().pending_all().unwrap().is_empty());
    let d = o.put(data_draft(&o, "d", &p, vec![2]).await).await.unwrap();
    let wire = s.fetch(d.name()).unwrap().unwrap();
    let env = decode_object(ndn_packet::Data::decode(wire).unwrap().content().unwrap()).unwrap();
    assert_eq!(
        env.wprev.as_ref(),
        Some(names[2].name()),
        "WPREV names its last"
    );
}

#[tokio::test]
async fn lc3_a_power_loss_after_reserve_and_after_seen() {
    let cs = CrashStore::new(&[]);
    let l = open(&store_of(&cs));
    let c = claim(&l, "p", A).await;
    let r = l.reserve(&c, 3).await.unwrap();
    let again = CrashStore::new(&cs.power_lost());
    let l = open(&store_of(&again));
    let c = claim(&l, "p", A).await;
    let r2 = l.reserve(&c, 1).await.unwrap();
    assert!(r2.first > r.first + 2, "{} after {}", r2.first, r.first);

    let v = version(&c.stream, 500, None);
    l.seen(&c.stream, 500, &v.name).unwrap();
    let r3 = l.reserve(&c, 2).await.unwrap();
    let lost = CrashStore::new(&again.power_lost());
    let l = open(&store_of(&lost));
    let c = claim(&l, "p", A).await;
    let r4 = l.reserve(&c, 1).await.unwrap();
    assert!(
        r4.first > 500 && r4.first > r3.first + 1,
        "{} after seen 500 and {}",
        r4.first,
        r3.first
    );
}

#[tokio::test]
async fn lc4_wprev_after_an_unclean_and_a_clean_open() {
    let (_ts, s) = test_store();
    let o = alice(&s);
    let p = o.put(pol_draft(&o, "p").await).await.unwrap();
    let env = |v: &VersionName| {
        let wire = s.fetch(v.name()).unwrap().unwrap();
        decode_object(ndn_packet::Data::decode(wire).unwrap().content().unwrap()).unwrap()
    };
    drop(o);
    let o = alice(&s);
    let d = o.put(data_draft(&o, "d", &p, vec![1]).await).await.unwrap();
    assert_eq!(env(&d).wprev, None, "unclean open: a stated gap");
    o.close().await.unwrap();
    drop(o);
    let o = alice(&s);
    let d2 = o.put(data_draft(&o, "d", &p, vec![2]).await).await.unwrap();
    assert_eq!(env(&d2).wprev.as_ref(), Some(d.name()), "clean open");
}

/// One lc5 run: 16 puts alternating two lanes, then a `put_many` over both claims, dying at
/// `cut` (losing unsynced writes when `lose`); then a new process puts once on each lane.
/// Returns the writes and syncs the first process made after setup.
async fn lc5_case(cut: u64, lose: bool) -> u64 {
    let cs = CrashStore::new(&[]);
    let s = store_of(&cs);
    let signer = Arc::new(Recording {
        inner: alice_key(),
        signed: std::sync::Mutex::new(Vec::new()),
    });
    let ledger = Arc::new(open(&s));
    let o = Objects::open(
        ledger.clone(),
        n(WRITER),
        signer.clone(),
        alice_key().public(),
    )
    .unwrap();
    let p = o.put(pol_draft(&o, "p").await).await.unwrap();
    let ca = claim(&ledger, "p", A).await;
    let cb = claim(&ledger, "p", B).await;
    let draft = |c: &Claim, id: String| Draft {
        oid: Some(readable(&id)),
        kind: 16,
        parents: vec![],
        policy: Some(p.clone()),
        claim: c.clone(),
        value: Value::Plain(Bytes::from(id.into_bytes())),
        path: None,
    };
    let start = cs.ops();
    cs.arm(cut);
    let mut batch = None;
    for i in 0..16 {
        let c = if i % 2 == 0 { &ca } else { &cb };
        if o.put(draft(c, format!("x{i}"))).await.is_err() {
            break;
        }
    }
    let many = vec![
        draft(&ca, "m0".into()),
        draft(&cb, "m1".into()),
        draft(&ca, "m2".into()),
        draft(&cb, "m3".into()),
    ];
    if let Ok(vs) = o.put_many(many).await {
        batch = Some(vs);
    }
    let used = cs.ops() - start;
    let left = if lose { cs.power_lost() } else { cs.killed() };
    drop(o);
    drop(ledger);

    let again = CrashStore::new(&left);
    let s = store_of(&again);
    let ledger = Arc::new(open(&s));
    let o = Objects::open(
        ledger.clone(),
        n(WRITER),
        signer.clone(),
        alice_key().public(),
    )
    .unwrap();
    if let Some(vs) = &batch {
        let held = vs
            .iter()
            .filter(|v| s.fetch(v.name()).unwrap().is_some())
            .count();
        assert!(
            held == 0 || held == vs.len(),
            "cut {cut}: put_many is all or none ({held} of {})",
            vs.len()
        );
    }
    let held_pol = s.fetch(p.name()).unwrap().is_some();
    if held_pol {
        for inst in [A, B] {
            let c = claim(&ledger, "p", inst).await;
            o.put(draft(&c, format!("after{}", c.stream.lane)))
                .await
                .unwrap();
        }
    }
    for ((lane, seq), names) in positions(&signer.signed.lock().unwrap()) {
        assert_eq!(
            names.len(),
            1,
            "cut {cut} lose {lose}: ({lane}, {seq}) signed twice: {names:?}"
        );
    }
    used
}

#[test]
fn lc5_random_kill_points_never_sign_a_position_twice() {
    use proptest::prelude::*;
    use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1000,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::deterministic_rng(RngAlgorithm::ChaCha),
    );
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    // Every kill point lies within the run's writes and syncs; a point drawn twice runs once.
    let total = rt.block_on(lc5_case(u64::MAX, false));
    let ran = std::cell::RefCell::new(std::collections::HashSet::new());
    runner
        .run(&(0..=total, any::<bool>()), |(cut, lose)| {
            if ran.borrow_mut().insert((cut, lose)) {
                rt.block_on(lc5_case(cut, lose));
            }
            Ok(())
        })
        .unwrap();
}

#[tokio::test]
async fn lc6_two_instances_kills_and_a_revoke() {
    let dry_ops = {
        let cs = CrashStore::new(&[]);
        lc6_round(&cs, 6).await;
        cs.ops()
    };
    for k in 0..dry_ops {
        let cs = CrashStore::new(&[]);
        cs.arm(k);
        let mut signed = lc6_round(&cs, 6).await;
        let again = CrashStore::new(&cs.killed());
        signed.extend(lc6_round(&again, 4).await);
        let mut seen: HashMap<(StreamKey, u64), Name> = HashMap::new();
        for (s, w, name) in signed {
            if let Some(prev) = seen.insert((s.clone(), w), name.clone()) {
                assert_eq!(prev, name, "cut {k}: ({:?}, {w}) signed twice", s.lane);
            }
        }
        // The revoked instance signs nothing more.
        let l = open(&store_of(&again));
        let a = claim(&l, "p", A).await;
        l.revoke_instance(A).await.unwrap();
        let e = l.reserve(&a, 1).await.unwrap_err();
        assert!(is(&e, NextStep::FixLocal, 32), "{e}");
    }
}

/// `rounds` rounds of instance A then B, each reserving, signing and recording one version;
/// returns every version signed, recorded or not.
async fn lc6_round(cs: &Arc<CrashStore>, rounds: usize) -> Vec<(StreamKey, u64, Name)> {
    let l = open(&store_of(cs));
    let mut out = Vec::new();
    let (Ok(a), Ok(b)) = (
        l.claim(alice_key_digest(), &super::ledger::pid("p"), A)
            .await,
        l.claim(alice_key_digest(), &super::ledger::pid("p"), B)
            .await,
    ) else {
        return out;
    };
    for _ in 0..rounds {
        for c in [&a, &b] {
            let Ok(r) = l.reserve(c, 1).await else {
                return out;
            };
            let v = version(&c.stream, r.first, r.wprev.as_ref());
            out.push((c.stream.clone(), r.first, v.name.clone()));
            if l.signed(c, vec![v]).await.is_err() {
                return out;
            }
        }
    }
    out
}

#[tokio::test]
async fn lc7_an_exhausted_stream() {
    let (_ts, s) = test_store();
    let l = open(&s);
    let c = claim(&l, "p", A).await;
    let top = 1u64 << 63;
    l.seen(&c.stream, top - 1, &version(&c.stream, top - 1, None).name)
        .unwrap();
    let e = l.reserve(&c, 2).await.unwrap_err();
    assert!(is(&e, NextStep::FixLocal, 33), "{e}");
    let r = l.reserve(&c, 1).await.unwrap();
    assert_eq!(r.first, top);
    let e = l.reserve(&c, 1).await.unwrap_err();
    assert!(is(&e, NextStep::FixLocal, 33), "{e}");
}

#[tokio::test]
async fn lc8_the_agent_signs_and_the_process_dies_before_signed() {
    let cs = CrashStore::new(&[]);
    let l = open(&store_of(&cs));
    let c = claim(&l, "p", A).await;
    let r = l.reserve(&c, 2).await.unwrap();
    // The agent signs w and keeps its high-water; the process dies before `signed`.
    let w = r.first;
    let _lost = version(&c.stream, w, r.wprev.as_ref());
    let w_hw = w;
    drop(l);

    let again = CrashStore::new(&cs.killed());
    let l = open(&store_of(&again));
    let c = claim(&l, "p", A).await;
    let r = l.reserve(&c, 1).await.unwrap();
    assert!(
        r.first > w_hw,
        "the agent accepts w' = {} > {w_hw}",
        r.first
    );
    l.signed(&c, vec![version(&c.stream, r.first, r.wprev.as_ref())])
        .await
        .unwrap();
}

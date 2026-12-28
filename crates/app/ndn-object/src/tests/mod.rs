//! Unit tests (`docs/specs/object.md`, Tests): st1–st7, pc1, w1–w4, p1–p6, lg1–lg14, lc1–lc8,
//! or1–or3, no1–no3.
//! c1 is `tests/corpus.rs`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use bytes::Bytes;
use ed25519_dalek::{Signer as _, SigningKey};
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::{Name, NameComponent, SignatureType};
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_signer::{BoxFuture, PacketSigner};
use ndn_sync::{DataStore, MemoryStore, StoreOp};

use crate::{Draft, LocalLedger, ObjectRoot, Objects, Oid, Store, Value, VersionName};

mod held;
mod ledger;
mod ledger_crash;
mod pieces;
mod policy_api;
mod put;
mod retention;
mod review;
mod store;
mod wire;

pub(crate) fn n(s: &str) -> Name {
    s.parse().unwrap()
}

pub(crate) fn reason(e: &Refused) -> (NextStep, u8) {
    (e.reason.next(), e.reason.n())
}

pub(crate) fn is(e: &Refused, class: NextStep, k: u8) -> bool {
    e.reason == Reason::new(class, k)
}

/// An Ed25519 `PacketSigner` over a fixed seed.
pub(crate) struct TestSigner {
    key: Name,
    sk: SigningKey,
}

impl TestSigner {
    pub(crate) fn new(seed: u8, key: &str) -> Self {
        TestSigner {
            key: n(key),
            sk: SigningKey::from_bytes(&[seed; 32]),
        }
    }

    pub(crate) fn public(&self) -> [u8; 32] {
        self.sk.verifying_key().to_bytes()
    }

    pub(crate) fn sign_now(&self, b: DataBuilder) -> Bytes {
        let sk = &self.sk;
        let fut = b.sign_fallible(SignatureType::SignatureEd25519, Some(&self.key), |r| {
            let sig = Bytes::copy_from_slice(&sk.sign(r).to_bytes());
            async move { Ok::<_, Refused>(sig) }
        });
        futures_block(fut).unwrap()
    }
}

/// Polls a future that never waits (the test signer's) to completion.
fn futures_block<F: Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match f.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(v) => v,
        std::task::Poll::Pending => unreachable!("the test signer never waits"),
    }
}

impl PacketSigner for TestSigner {
    fn key(&self) -> &Name {
        &self.key
    }
    fn sign<'a>(&'a self, data: DataBuilder) -> BoxFuture<'a, Result<Bytes, Refused>> {
        let w = self.sign_now(data);
        Box::pin(async move { Ok(w) })
    }
    fn sign_many<'a>(
        &'a self,
        data: Vec<DataBuilder>,
    ) -> BoxFuture<'a, Result<Vec<Bytes>, Refused>> {
        let w = data.into_iter().map(|d| self.sign_now(d)).collect();
        Box::pin(async move { Ok(w) })
    }
    fn sign_interest<'a>(&'a self, _i: InterestBuilder) -> BoxFuture<'a, Result<Bytes, Refused>> {
        Box::pin(async { Err(refuse()) })
    }
}

fn refuse() -> Refused {
    Refused {
        reason: Reason::new(NextStep::AskOwner, 9),
        why: "test signer refuses".into(),
        retry_after_ms: None,
    }
}

/// Refuses whenever its batch holds more than one Data (the 2nd of a `put_many`).
pub(crate) struct RefuseSecond(pub TestSigner);

impl PacketSigner for RefuseSecond {
    fn key(&self) -> &Name {
        self.0.key()
    }
    fn sign<'a>(&'a self, data: DataBuilder) -> BoxFuture<'a, Result<Bytes, Refused>> {
        self.0.sign(data)
    }
    fn sign_many<'a>(
        &'a self,
        data: Vec<DataBuilder>,
    ) -> BoxFuture<'a, Result<Vec<Bytes>, Refused>> {
        if data.len() >= 2 {
            return Box::pin(async { Err(refuse()) });
        }
        self.0.sign_many(data)
    }
    fn sign_interest<'a>(&'a self, i: InterestBuilder) -> BoxFuture<'a, Result<Bytes, Refused>> {
        self.0.sign_interest(i)
    }
}

/// A `MemoryStore` that counts `apply` calls, whose `sync` can fail, and whose next `sync`
/// can be held until released ([`TestStore::hold_next_sync`]).
#[derive(Default)]
pub(crate) struct TestStore {
    pub mem: MemoryStore,
    pub applies: AtomicU64,
    pub fail_sync: AtomicBool,
    hold_next: AtomicBool,
    held: std::sync::Mutex<bool>,
    release: std::sync::Condvar,
}

impl TestStore {
    pub(crate) fn applies(&self) -> u64 {
        self.applies.load(Ordering::SeqCst)
    }

    /// The next `sync` waits until [`Self::release`].
    pub(crate) fn hold_next_sync(&self) {
        *self.held.lock().unwrap() = true;
        self.hold_next.store(true, Ordering::SeqCst);
    }

    pub(crate) fn release(&self) {
        *self.held.lock().unwrap() = false;
        self.release.notify_all();
    }
}

/// A store over a `TestStore` whose `scan_under` finds nothing (a backend error, or a store
/// that cannot enumerate).
pub(crate) struct NoScan(pub Arc<TestStore>);

impl DataStore for NoScan {
    fn insert(&self, name: Name, wire: Bytes) {
        self.0.insert(name, wire)
    }
    fn get(&self, name: &Name) -> Option<Bytes> {
        self.0.get(name)
    }
    fn remove(&self, name: &Name) {
        self.0.remove(name)
    }
    fn apply(&self, ops: Vec<StoreOp>) {
        self.0.apply(ops)
    }
    fn sync(&self) -> std::io::Result<()> {
        self.0.sync()
    }
}

/// A signer that, while held, waits in `sign` until released.
pub(crate) struct GatedSigner {
    pub inner: TestSigner,
    pub hold: AtomicBool,
    pub entered: tokio::sync::Notify,
    pub go: tokio::sync::Notify,
}

impl PacketSigner for GatedSigner {
    fn key(&self) -> &Name {
        self.inner.key()
    }
    fn sign<'a>(&'a self, data: DataBuilder) -> BoxFuture<'a, Result<Bytes, Refused>> {
        Box::pin(async move {
            if self.hold.load(Ordering::SeqCst) {
                self.entered.notify_one();
                self.go.notified().await;
            }
            self.inner.sign(data).await
        })
    }
    fn sign_many<'a>(
        &'a self,
        data: Vec<DataBuilder>,
    ) -> BoxFuture<'a, Result<Vec<Bytes>, Refused>> {
        self.inner.sign_many(data)
    }
    fn sign_interest<'a>(&'a self, i: InterestBuilder) -> BoxFuture<'a, Result<Bytes, Refused>> {
        self.inner.sign_interest(i)
    }
}

impl DataStore for TestStore {
    fn insert(&self, name: Name, wire: Bytes) {
        self.mem.insert(name, wire)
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
        self.mem.remove(name)
    }
    fn apply(&self, ops: Vec<StoreOp>) {
        self.applies.fetch_add(1, Ordering::SeqCst);
        self.mem.apply(ops)
    }
    fn sync(&self) -> std::io::Result<()> {
        if self.hold_next.swap(false, Ordering::SeqCst) {
            let mut held = self.held.lock().unwrap();
            while *held {
                held = self.release.wait(held).unwrap();
            }
        }
        if self.fail_sync.load(Ordering::SeqCst) {
            return Err(std::io::Error::other("disk gone"));
        }
        Ok(())
    }
}

pub(crate) fn test_store() -> (Arc<TestStore>, Store) {
    let ts = Arc::new(TestStore::default());
    let s = Store::open(ts.clone() as Arc<dyn DataStore>).unwrap();
    (ts, s)
}

pub(crate) const WRITER: &str = "/alice/laptop";
pub(crate) const KEY: &str = "/alice/laptop/KEY/k1";
/// The instance the draft helpers claim as.
pub(crate) const INSTANCE: [u8; 16] = [1; 16];

/// An `Objects` for `/alice/laptop` on `store` through a fresh `LocalLedger` that knows `own`.
pub(crate) fn objects(
    store: &Store,
    signer: Arc<dyn PacketSigner>,
    own: [u8; 32],
) -> Result<Objects, Refused> {
    let ledger = LocalLedger::open(store.clone(), &[own])?;
    Objects::open(Arc::new(ledger), n(WRITER), signer, own)
}

/// An `Objects` for `/alice/laptop` on `store` with the default test key.
pub(crate) fn alice(store: &Store) -> Objects {
    let s = TestSigner::new(7, KEY);
    let own = s.public();
    objects(store, Arc::new(s), own).unwrap()
}

pub(crate) fn readable(oid: &str) -> Oid {
    Oid {
        root: ObjectRoot::derived(&n(WRITER), oid.as_bytes()),
        readable: vec![NameComponent::generic(Bytes::copy_from_slice(
            oid.as_bytes(),
        ))],
    }
}

/// `o`'s claim (as [`INSTANCE`]) on the stream of `pid`.
pub(crate) async fn claim_on(o: &Objects, pid: &Name) -> ndn_signer::Claim {
    use ndn_signer::StreamLedger;
    o.ledger()
        .claim(o.key_digest(), pid, INSTANCE)
        .await
        .unwrap()
}

/// A root policy draft, on its own stream.
pub(crate) async fn pol_draft(o: &Objects, oid: &str) -> Draft {
    Draft {
        oid: Some(readable(oid)),
        kind: crate::KIND_POL,
        parents: vec![],
        policy: None,
        claim: claim_on(o, &readable(oid).pid()).await,
        value: Value::Plain(Bytes::from_static(b"policy")),
        path: None,
    }
}

/// A data draft under `policy`, on the policy's stream.
pub(crate) async fn data_draft(
    o: &Objects,
    oid: &str,
    policy: &VersionName,
    value: Vec<u8>,
) -> Draft {
    Draft {
        oid: Some(readable(oid)),
        kind: 16,
        parents: vec![],
        policy: Some(policy.clone()),
        claim: claim_on(o, &policy.pid()).await,
        value: Value::Plain(Bytes::from(value)),
        path: None,
    }
}

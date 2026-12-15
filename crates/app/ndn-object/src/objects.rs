//! M1b: object versions in the `OBJECT` envelope (`docs/specs/object.md`, Objects).

use std::collections::{HashMap, VecDeque};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;

use bytes::Bytes;
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Name, NameComponent};
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_signer::PacketSigner;
use ndn_sync::StoreOp;
use parking_lot::Mutex;
use tokio::sync::Semaphore;

use crate::net::Net;
use crate::pieces::{Assembler, PieceError, Pieces, join, split};
use crate::refusal;
use crate::reserve::{Last, StreamId, clean_key, load, read_clean, read_stream, write_ops};
use crate::store::{Inserted, Store, admissible, key, read};
use crate::wire::{
    Blob, Body, Carried, INLINE_MAX, KIND_POL, Object, ObjectRoot, Oid, PARENTS_MAX, POL,
    VALUE_MAX, VersionName, check_object, decode_object, encode_object, keyword_of, object_prefix,
    sha256, version_digest, version_name,
};

/// The most drafts in one `put_many`.
const BATCH_MAX: usize = 64;
/// How far `R` moves at a time.
const RESERVE_STEP: u64 = 64;
/// The alert queue's bound.
const ALERTS_MAX: usize = 64;
/// Joins at once per `Objects`.
const JOINS_MAX: usize = 4;
/// Pieces asked for at once by one join.
const WINDOW: usize = 16;

/// A version's value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Plain(Bytes),
    /// Ciphertext and the ACL version it is sealed under; never decrypted here.
    Sealed {
        acl: Name,
        ct: Bytes,
    },
}

impl Value {
    fn len(&self) -> u64 {
        match self {
            Value::Plain(b) | Value::Sealed { ct: b, .. } => b.len() as u64,
        }
    }
}

/// What `put` signs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Draft {
    /// `None`: a new object with a fresh random root (required for a sealed one).
    pub oid: Option<Oid>,
    pub kind: u64,
    pub parents: Vec<VersionName>,
    pub policy: Option<VersionName>,
    pub lane: u16,
    pub value: Value,
}

/// What `admit` came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Admitted {
    New(VersionName),
    Same(VersionName),
    /// Another copy at a version Name already held: kept as evidence.
    Equivocation(VersionName),
}

/// What the caller should look at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Alert {
    /// An own version, validly signed, at or above this stream's next position: this device
    /// was restored from an old copy. Later versions sign above `seen`.
    RolledBack {
        policy: Name,
        lane: u16,
        reserved: u64,
        seen: u64,
    },
    /// Two copies at one version Name.
    Equivocation {
        name: Name,
        first: [u8; 32],
        other: [u8; 32],
    },
}

#[derive(Debug)]
struct Stream {
    /// `R` behind a returned sync: positions up to it may be signed.
    r: u64,
    /// The highest `R` written (synced or not); a write never goes below it.
    written: u64,
    /// The next position to sign.
    next: u64,
    last: Last,
    /// The next version names no `WPREV` (unclean open).
    gap: bool,
    /// The highest own position seen elsewhere: never signed at or below.
    floor: u64,
}

impl Stream {
    /// A stream as its durable records leave it (`None`: never written).
    fn from_records(rec: Option<(u64, Last)>, unclean: bool) -> Stream {
        match rec {
            Some((r, last)) => Stream {
                r,
                written: r,
                next: r.max(last.wseq) + 1,
                last,
                gap: unclean,
                floor: 0,
            },
            None => Stream {
                r: 0,
                written: 0,
                next: 1,
                last: Last::default(),
                gap: false,
                floor: 0,
            },
        }
    }
}

struct Slot {
    /// Held from position through signing to `apply`.
    order: tokio::sync::Mutex<()>,
    st: Mutex<Stream>,
}

/// Open writers: (DataStore pointer, signer key).
static WRITERS: Mutex<Vec<(usize, Name)>> = parking_lot::const_mutex(Vec::new());

struct Inner {
    store: Store,
    writer: Name,
    signer: Arc<dyn PacketSigner>,
    own: [u8; 32],
    /// The streams used since open, each read from its own records by key when first used.
    streams: Mutex<HashMap<StreamId, Arc<Slot>>>,
    /// No `clean` record was found at open.
    unclean: bool,
    /// Taken shared by every `put`, exclusively by `close`.
    closing: tokio::sync::RwLock<()>,
    /// A failed sync: every later `put` refuses until reopened.
    failed: Mutex<Option<String>>,
    /// The `clean` record is in the store: remove it, durably, before signing.
    clean_on_disk: AtomicBool,
    alerts: Mutex<(VecDeque<Alert>, u64)>,
    joins: Semaphore,
    registered: (usize, Name),
}

impl Drop for Inner {
    fn drop(&mut self) {
        WRITERS.lock().retain(|w| *w != self.registered);
    }
}

/// The one writer of a [`Store`] for one key.
pub struct Objects {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Objects {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Objects")
            .field("writer", &self.inner.writer)
            .finish_non_exhaustive()
    }
}

/// A draft made ready to sign: everything but its position.
struct Ready {
    kind: u64,
    prefix: Name,
    stream: StreamId,
    parents: Vec<Name>,
    policy: Option<Name>,
    value: Carried,
    pieces: Option<Pieces>,
    new_root: Option<ObjectRoot>,
}

fn roots_key(root: &ObjectRoot) -> Name {
    key(
        "roots",
        [NameComponent::generic(Bytes::copy_from_slice(&root.0))],
    )
}

/// Run `fs` to completion together.
async fn all<F: Future>(fs: Vec<F>) -> Vec<F::Output> {
    let mut fs: Vec<Pin<Box<F>>> = fs.into_iter().map(Box::pin).collect();
    let mut out: Vec<Option<F::Output>> = fs.iter().map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut pending = false;
        for (f, o) in fs.iter_mut().zip(out.iter_mut()) {
            if o.is_none() {
                match f.as_mut().poll(cx) {
                    Poll::Ready(v) => *o = Some(v),
                    Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await;
    out.into_iter().flatten().collect()
}

/// The store's blocking `sync`, on the blocking pool unless it returns at once.
async fn sync(store: &Store) -> Result<(), Refused> {
    #[cfg(not(target_arch = "wasm32"))]
    if !store.ds().sync_is_immediate() {
        let s = store.clone();
        return tokio::task::spawn_blocking(move || s.sync())
            .await
            .map_err(|e| refusal::local(format_args!("the store's sync did not finish ({e})")))?;
    }
    store.sync()
}

impl Objects {
    /// The writer `writer` of `store`, signing through `signer`, whose public key is
    /// `own_ed25519` (to recognise its own versions restored elsewhere). A second open of one
    /// store for one key in this process is `FixLocal` 3; damaged stream records `FixLocal` 1.
    pub fn open(
        store: Store,
        writer: Name,
        signer: Arc<dyn PacketSigner>,
        own_ed25519: [u8; 32],
    ) -> Result<Self, Refused> {
        let ptr = Arc::as_ptr(store.ds()) as *const u8 as usize;
        let registered = (ptr, signer.key().clone());
        let ds = &**store.ds();
        let clean = read_clean(ds)?;
        // A scan only finds damage early; every stream is read by key when first used.
        load(ds, signer.key())?;
        {
            let mut w = WRITERS.lock();
            if w.contains(&registered) {
                return Err(refusal::second_writer());
            }
            w.push(registered.clone());
        }
        Ok(Objects {
            inner: Arc::new(Inner {
                store,
                writer,
                signer,
                own: own_ed25519,
                streams: Mutex::new(HashMap::new()),
                unclean: !clean,
                closing: tokio::sync::RwLock::new(()),
                failed: Mutex::new(None),
                clean_on_disk: AtomicBool::new(clean),
                alerts: Mutex::new((VecDeque::new(), 0)),
                joins: Semaphore::new(JOINS_MAX),
                registered,
            }),
        })
    }

    /// The store this writes.
    pub fn store(&self) -> &Store {
        &self.inner.store
    }

    /// The slot of `s`, its state read from the stream's records by key the first time.
    fn slot(&self, s: &StreamId) -> Result<Arc<Slot>, Refused> {
        if let Some(slot) = self.inner.streams.lock().get(s) {
            return Ok(Arc::clone(slot));
        }
        // Read outside the shared lock; the first slot inserted wins.
        let rec = read_stream(&**self.inner.store.ds(), self.inner.signer.key(), s)?;
        let fresh = Arc::new(Slot {
            order: tokio::sync::Mutex::new(()),
            st: Mutex::new(Stream::from_records(rec, self.inner.unclean)),
        });
        Ok(Arc::clone(
            self.inner.streams.lock().entry(s.clone()).or_insert(fresh),
        ))
    }

    /// Queue an alert. At the bound the oldest equivocation goes; a `RolledBack` never does.
    fn alert(&self, a: Alert) {
        let mut q = self.inner.alerts.lock();
        if q.0.len() >= ALERTS_MAX
            && let Some(i) =
                q.0.iter()
                    .position(|x| matches!(x, Alert::Equivocation { .. }))
        {
            q.0.remove(i);
            q.1 += 1;
            tracing::warn!(
                dropped = q.1,
                "ndn-object alert queue full; oldest equivocation alert dropped"
            );
        }
        q.0.push_back(a);
    }

    /// The alerts since the last call (at most 64; older ones were dropped and counted).
    pub fn take_alerts(&self) -> Vec<Alert> {
        self.inner.alerts.lock().0.drain(..).collect()
    }

    fn fail(&self, e: Refused) -> Refused {
        *self.inner.failed.lock() = Some(e.why.clone());
        e
    }

    async fn sync(&self) -> Result<(), Refused> {
        sync(&self.inner.store).await.map_err(|e| self.fail(e))
    }

    /// Sign and store one version; never touches the network.
    pub async fn put(&self, d: Draft) -> Result<VersionName, Refused> {
        Ok(self.put_inner(vec![d], false).await?.remove(0))
    }

    /// Sign (one `sign_many`) and store up to 64 versions in one `apply`, all or none.
    pub async fn put_many(&self, ds: Vec<Draft>) -> Result<Vec<VersionName>, Refused> {
        if ds.len() > BATCH_MAX {
            return Err(refusal::too_big(format!(
                "{} drafts are over the {BATCH_MAX} of one put_many",
                ds.len()
            )));
        }
        let total: u64 = ds.iter().map(|d| d.value.len()).sum();
        if total > VALUE_MAX {
            return Err(refusal::too_big(format!(
                "{total} octets of values are over the 64 MiB of one put_many"
            )));
        }
        self.put_inner(ds, true).await
    }

    fn prepare(&self, d: Draft) -> Result<Ready, Refused> {
        if d.value.len() > VALUE_MAX {
            return Err(refusal::too_big(format!(
                "a value of {} octets is over 64 MiB",
                d.value.len()
            )));
        }
        let keyword = keyword_of(d.kind)?;
        if d.parents.len() > PARENTS_MAX {
            return Err(refusal::malformed(format_args!(
                "{} parents are over {PARENTS_MAX}",
                d.parents.len()
            )));
        }
        if let Some(p) = &d.policy
            && p.keyword() != POL
        {
            return Err(refusal::malformed(format_args!(
                "the policy {} is not a pol version",
                p.name()
            )));
        }
        if d.policy.is_none() && d.kind != KIND_POL {
            return Err(refusal::malformed(
                "a draft names no policy (only a root pol version names none)",
            ));
        }
        let sealed = matches!(d.value, Value::Sealed { .. });
        let mut new_root = None;
        let oid = if sealed {
            self.sealed_oid(&d)?
        } else {
            match d.oid.clone() {
                Some(oid) => {
                    if d.parents.iter().any(|p| p.root() != oid.root) {
                        return Err(refusal::malformed(
                            "a parent is a version of another object",
                        ));
                    }
                    oid
                }
                None if d.parents.is_empty() => Oid {
                    root: ObjectRoot::random()?,
                    readable: Vec::new(),
                },
                None => {
                    return Err(refusal::malformed(
                        "a continuation (parents given) names no oid",
                    ));
                }
            }
        };
        if sealed && d.parents.is_empty() {
            new_root = Some(oid.root);
        }
        let prefix = object_prefix(&self.inner.writer, keyword, &oid);
        let stream = StreamId {
            policy: match &d.policy {
                Some(p) => p.object_prefix(),
                None => prefix.clone(),
            },
            lane: d.lane,
        };
        let (bytes, acl) = match d.value {
            Value::Plain(b) => (b, None),
            Value::Sealed { acl, ct } => (ct, Some(acl)),
        };
        let (body, pieces) = if bytes.len() <= INLINE_MAX {
            (Body::Inline(bytes), None)
        } else {
            let p = split(&prefix, &bytes);
            (Body::Blob(p.blob), Some(p))
        };
        Ok(Ready {
            kind: d.kind,
            prefix,
            stream,
            parents: d.parents.iter().map(|p| p.name().clone()).collect(),
            policy: d.policy.map(|p| p.name().clone()),
            value: match acl {
                Some(acl) => Carried::Sealed { acl, body },
                None => Carried::Plain(body),
            },
            pieces,
            new_root,
        })
    }

    /// The id of a sealed draft: a fresh random root for a new object; for a continuation the
    /// parents' one root, known here as sealed (`roots/`, or every held parent sealed).
    fn sealed_oid(&self, d: &Draft) -> Result<Oid, Refused> {
        if d.oid.as_ref().is_some_and(|o| !o.readable.is_empty()) {
            return Err(refusal::sealed_id(
                "the sealed draft has a readable component",
            ));
        }
        let Some(first) = d.parents.first() else {
            if d.oid.is_some() {
                return Err(refusal::sealed_id("a new sealed object was given a root"));
            }
            return Ok(Oid {
                root: ObjectRoot::random()?,
                readable: Vec::new(),
            });
        };
        let root = first.root();
        if d.parents.iter().any(|p| p.root() != root)
            || d.oid.as_ref().is_some_and(|o| o.root != root)
        {
            return Err(refusal::sealed_id(
                "the parents of a sealed draft do not share one root",
            ));
        }
        let ds = &**self.inner.store.ds();
        let known = read(ds, &roots_key(&root), "sealed-root record", |v| {
            (v.as_ref() == [1]).then_some(())
        })?
        .is_some();
        if !known {
            let mut held = 0;
            for p in &d.parents {
                let VersionCopy::Found(wire) = self.version_copy(p)? else {
                    continue;
                };
                held += 1;
                let data = admissible(&wire)?;
                let o = decode_object(data.content().unwrap_or(&Bytes::new()))?;
                if !matches!(o.value, Carried::Sealed { .. }) {
                    held = 0;
                    break;
                }
            }
            if held == 0 {
                return Err(refusal::sealed_id(
                    "the parents' root is not known here as sealed",
                ));
            }
        }
        Ok(Oid {
            root,
            readable: Vec::new(),
        })
    }

    fn check_failed(&self) -> Result<(), Refused> {
        match self.inner.failed.lock().clone() {
            Some(why) => Err(refusal::local(format_args!(
                "an earlier sync failed ({why}); nothing is signed until the store is reopened"
            ))),
            None => Ok(()),
        }
    }

    async fn put_inner(&self, ds: Vec<Draft>, many: bool) -> Result<Vec<VersionName>, Refused> {
        self.check_failed()?;
        let ready = ds
            .into_iter()
            .map(|d| self.prepare(d))
            .collect::<Result<Vec<_>, _>>()?;
        let mut ids: Vec<StreamId> = ready.iter().map(|r| r.stream.clone()).collect();
        ids.sort();
        ids.dedup();
        let slots = ids
            .iter()
            .map(|s| self.slot(s))
            .collect::<Result<Vec<_>, _>>()?;
        let _open = self.inner.closing.read().await;
        let mut order = Vec::with_capacity(slots.len());
        for s in &slots {
            order.push(s.order.lock().await);
        }
        self.check_failed()?;
        let at = |s: &StreamId| ids.binary_search(s).unwrap_or_default();
        let key = self.inner.signer.key();
        if self.inner.clean_on_disk.load(Ordering::SeqCst) {
            self.inner.store.ds().remove(&clean_key());
            self.sync().await?;
            self.inner.clean_on_disk.store(false, Ordering::SeqCst);
        }
        loop {
            let mut want: Vec<u64> = slots.iter().map(|s| s.st.lock().next).collect();
            let mut pos = Vec::with_capacity(ready.len());
            for r in &ready {
                let i = at(&r.stream);
                pos.push(want[i]);
                want[i] += 1;
            }
            // Reservations: written under the stream's lock, never below an R written (by a
            // put or a rollback), then synced before anything is signed.
            let mut synced = Vec::new();
            for (i, s) in slots.iter().enumerate() {
                let mut st = s.st.lock();
                let top = want[i] - 1;
                if top <= st.r {
                    continue;
                }
                if top > st.written {
                    let r = st.written + (top - st.written).div_ceil(RESERVE_STEP) * RESERVE_STEP;
                    self.inner
                        .store
                        .ds()
                        .apply(write_ops(key, &ids[i], r, &st.last).into());
                    st.written = r;
                }
                synced.push((i, st.written));
            }
            if !synced.is_empty() {
                self.sync().await?;
                for (i, r) in synced {
                    let mut st = slots[i].st.lock();
                    st.r = st.r.max(r);
                }
            }
            let passed = |w: u64, i: usize| w <= slots[i].st.lock().floor;
            if ready
                .iter()
                .zip(&pos)
                .any(|(r, &w)| passed(w, at(&r.stream)))
            {
                continue;
            }
            // The envelopes, WPREV chained through the batch.
            let mut prev: Vec<Option<Name>> = slots
                .iter()
                .map(|s| {
                    let st = s.st.lock();
                    if st.gap { None } else { st.last.name.clone() }
                })
                .collect();
            let mut builders = Vec::with_capacity(ready.len());
            let mut names = Vec::with_capacity(ready.len());
            for (r, &w) in ready.iter().zip(&pos) {
                let i = at(&r.stream);
                let o = Object {
                    kind: r.kind,
                    parents: r.parents.clone(),
                    policy: r.policy.clone(),
                    lane: r.stream.lane,
                    seq: w,
                    wprev: prev[i].clone(),
                    value: r.value.clone(),
                };
                let content = encode_object(&o);
                let name = version_name(r.prefix.clone(), &content);
                prev[i] = Some(name.clone());
                builders.push(DataBuilder::new(name.clone(), &content));
                names.push(VersionName::parse(name)?);
            }
            let signed = if many {
                self.inner.signer.sign_many(builders).await?
            } else {
                let b = builders.pop().unwrap_or_else(|| unreachable!());
                vec![self.inner.signer.sign(b).await?]
            };
            // Commit under the stream locks, unless a sync failed meanwhile, or an own version
            // admitted meanwhile passed a position (then position and sign again).
            let mut guards: Vec<_> = slots.iter().map(|s| s.st.lock()).collect();
            self.check_failed()?;
            if ready
                .iter()
                .zip(&pos)
                .any(|(r, &w)| w <= guards[at(&r.stream)].floor)
            {
                continue;
            }
            let pieces: Vec<Bytes> = ready
                .iter()
                .flat_map(|r| {
                    r.pieces
                        .iter()
                        .flat_map(|p| p.packets.iter().map(|q| q.wire.clone()))
                })
                .collect();
            let mut extra = Vec::new();
            let mut lasts: Vec<Option<Last>> = vec![None; slots.len()];
            for ((r, &w), v) in ready.iter().zip(&pos).zip(&names) {
                lasts[at(&r.stream)] = Some(Last {
                    wseq: w,
                    name: Some(v.name().clone()),
                });
                if let Some(root) = &r.new_root {
                    extra.push(StoreOp::Insert(roots_key(root), Bytes::from_static(&[1])));
                }
            }
            for (i, last) in lasts.iter().enumerate() {
                if let Some(last) = last {
                    extra.extend(write_ops(key, &ids[i], guards[i].written, last));
                }
            }
            let (_, displaced) = self.inner.store.commit(pieces, signed, extra)?;
            for (name, first, other) in displaced {
                self.alert(Alert::Equivocation { name, first, other });
            }
            for (g, last) in guards.iter_mut().zip(lasts) {
                if let Some(last) = last {
                    g.next = last.wseq + 1;
                    g.last = last;
                    g.gap = false;
                }
            }
            drop(guards);
            drop(order);
            return Ok(names);
        }
    }

    /// Decode, check (no authority) and store a version; raise `Equivocation` and
    /// `RolledBack` alerts.
    pub fn admit(&self, wire: Bytes) -> Result<Admitted, Refused> {
        let data = admissible(&wire)?;
        let v = VersionName::parse((*data.name).clone())?;
        let empty = Bytes::new();
        let content = data.content().unwrap_or(&empty);
        let o = decode_object(content)?;
        if version_digest(&v.object_prefix(), content) != v.digest() {
            return Err(refusal::bad_digest(v.name()));
        }
        check_object(&v, &o)?;
        // Everything that can refuse runs before the version is stored.
        let own_key = data
            .sig_info()
            .and_then(|s| s.key_locator_name())
            .is_some_and(|k| *k == *self.inner.signer.key());
        let own = if v.writer() == self.inner.writer
            && own_key
            && ndn_crypto_core::verify_data_ed25519(&wire, &self.inner.own)
        {
            let stream = StreamId {
                policy: match &o.policy {
                    Some(p) => VersionName::parse(p.clone())?.object_prefix(),
                    None => v.object_prefix(),
                },
                lane: o.lane,
            };
            Some((self.slot(&stream)?, stream))
        } else {
            None
        };
        let admitted = match self.inner.store.insert(wire.clone())? {
            Inserted::New => Admitted::New(v.clone()),
            Inserted::Same => Admitted::Same(v.clone()),
            Inserted::Equivocation { first } => {
                self.alert(Alert::Equivocation {
                    name: v.name().clone(),
                    first,
                    other: sha256(&wire),
                });
                Admitted::Equivocation(v.clone())
            }
        };
        if let Some((slot, stream)) = own {
            self.rolled_back(&slot, &stream, &v, &o);
        }
        Ok(admitted)
    }

    /// An own, validly signed version at `o.seq`: if at or above the stream's next position,
    /// move the stream above it. `R ≥ seen + 64` and `last` are written at once, under the
    /// stream's lock and never below what was written; they are made durable by the sync
    /// every `put` makes before it signs a position past the synced `R`, so no blocking sync
    /// runs here.
    fn rolled_back(&self, slot: &Slot, stream: &StreamId, v: &VersionName, o: &Object) {
        let mut st = slot.st.lock();
        let seen = o.seq;
        if seen < st.next {
            return;
        }
        self.alert(Alert::RolledBack {
            policy: stream.policy.clone(),
            lane: o.lane,
            reserved: st.written,
            seen,
        });
        let r = st.written.max(seen + RESERVE_STEP);
        if seen > st.last.wseq {
            st.last = Last {
                wseq: seen,
                name: Some(v.name().clone()),
            };
        }
        self.inner
            .store
            .ds()
            .apply(write_ops(self.inner.signer.key(), stream, r, &st.last).into());
        st.written = r;
        st.next = seen + 1;
        st.floor = st.floor.max(seen);
    }

    /// The first held copy of `v` whose `VersionDigest` checks.
    fn version_copy(&self, v: &VersionName) -> Result<VersionCopy, Refused> {
        let store = &self.inner.store;
        let mut found = VersionCopy::Absent;
        for d in store.listed(v.name())? {
            match store.fetch(&v.name().clone().append_implicit_digest(d)) {
                Ok(Some(w)) if vd_checks(v, &w) => return Ok(VersionCopy::Found(w)),
                Ok(Some(_)) => found = VersionCopy::Mismatch,
                Ok(None) => {}
                Err(e) if e.reason == Reason::new(NextStep::RetryLater, 1) => {
                    if matches!(found, VersionCopy::Absent) {
                        found = VersionCopy::Forgotten;
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(found)
    }

    /// The envelope of `v` from `net` (a reply whose `VersionDigest` fails is passed over),
    /// admitted. No piece is asked for.
    pub async fn fetch(&self, net: &Net, v: &VersionName) -> Result<Admitted, Refused> {
        let wire = net.fetch_where(v.name(), None, |w| vd_checks(v, w)).await?;
        self.admit(wire)
    }

    /// The value of `v`: inline from the envelope, or joined from verified pieces (with `net`,
    /// missing or damaged pieces are fetched from whichever node answers). Sealed values stay
    /// ciphertext.
    pub async fn value(&self, v: &VersionName, net: Option<&Net>) -> Result<Value, Refused> {
        let store = &self.inner.store;
        let wire = match self.version_copy(v)? {
            VersionCopy::Found(w) => w,
            other => match net {
                Some(net) => {
                    self.fetch(net, v).await?;
                    match self.version_copy(v)? {
                        VersionCopy::Found(w) => w,
                        _ => return Err(refusal::incomplete(v.name())),
                    }
                }
                None => {
                    return Err(match other {
                        VersionCopy::Forgotten => refusal::forgotten(v.name()),
                        VersionCopy::Mismatch => refusal::bad_digest(v.name()),
                        _ => refusal::incomplete(v.name()),
                    });
                }
            },
        };
        let data = admissible(&wire)?;
        let o = decode_object(data.content().unwrap_or(&Bytes::new()))?;
        let (blob, acl) = match o.value {
            Carried::Plain(Body::Inline(b)) => return Ok(Value::Plain(b)),
            Carried::Sealed {
                acl,
                body: Body::Inline(ct),
            } => return Ok(Value::Sealed { acl, ct }),
            Carried::Plain(Body::Blob(b)) => (b, None),
            Carried::Sealed {
                acl,
                body: Body::Blob(b),
            } => (b, Some(acl)),
        };
        let envelope = v.name().clone().append_implicit_digest(sha256(&wire));
        let _permit = self
            .inner
            .joins
            .acquire()
            .await
            .map_err(|_| refusal::local("the join limiter closed"))?;
        let prefix = v.object_prefix();
        let payload = match (self.join_local(&prefix, &blob), net) {
            (Ok(p), _) => p,
            (Err(PieceError::Shape { name, why }), _) => {
                return Err(refusal::malformed(format_args!("piece {name}: {why}")));
            }
            (Err(_), Some(net)) => {
                self.assemble(net, &prefix, &blob).await?;
                store.unforget(&envelope);
                self.join_local(&prefix, &blob).map_err(|e| match e {
                    PieceError::Shape { name, why } => {
                        refusal::malformed(format_args!("piece {name}: {why}"))
                    }
                    PieceError::Incomplete { missing, .. } => refusal::incomplete(&missing),
                    PieceError::Wrong { name, .. } => refusal::damaged(&name),
                })?
            }
            (Err(PieceError::Wrong { name, .. }), None) => return Err(refusal::damaged(&name)),
            (Err(PieceError::Incomplete { missing, digest }), None) => {
                let full = missing.clone().append_implicit_digest(digest);
                return Err(
                    match (store.forgotten(&envelope)?, store.forgotten(&full)?) {
                        (None, None) => refusal::incomplete(&missing),
                        _ => refusal::forgotten(&missing),
                    },
                );
            }
        };
        if sha256(&payload) != blob.payload {
            return Err(refusal::malformed(
                "the joined payload is not the one O_BLOB names",
            ));
        }
        let payload = Bytes::from(payload);
        Ok(match acl {
            Some(acl) => Value::Sealed { acl, ct: payload },
            None => Value::Plain(payload),
        })
    }

    fn join_local(&self, prefix: &Name, blob: &Blob) -> Result<Vec<u8>, PieceError> {
        let ds = self.inner.store.ds();
        join(
            prefix,
            blob,
            |n, d| ds.get(&n.clone().append_implicit_digest(*d)),
            |n, d| ds.contains(&n.clone().append_implicit_digest(*d)),
        )
    }

    /// Fetch every piece not held intact, each proven by its parent's digest, and store the
    /// proven ones.
    async fn assemble(&self, net: &Net, prefix: &Name, blob: &Blob) -> Result<(), Refused> {
        let ds = self.inner.store.ds();
        let mut asm = Assembler::new(prefix, blob);
        loop {
            let wanted = asm.next_wanted(WINDOW);
            if wanted.is_empty() {
                return Ok(());
            }
            let mut need = Vec::new();
            for (kind, name, d) in wanted {
                let held = ds.get(&name.clone().append_implicit_digest(d));
                match held.map(|w| asm.offer(kind, &w)) {
                    Some(Ok(_)) => {}
                    Some(Err(PieceError::Shape { name, why })) => {
                        return Err(refusal::malformed(format_args!("piece {name}: {why}")));
                    }
                    _ => need.push((kind, name, d)),
                }
            }
            let got = all(need
                .iter()
                .map(|(_, n, d)| net.fetch(n, Some(*d)))
                .collect())
            .await;
            let mut keep = Vec::new();
            for ((kind, _, _), wire) in need.into_iter().zip(got) {
                let wire = wire?;
                match asm.offer(kind, &wire) {
                    Ok(true) => keep.push(wire),
                    Ok(false) => {}
                    Err(PieceError::Shape { name, why }) => {
                        return Err(refusal::malformed(format_args!("piece {name}: {why}")));
                    }
                    Err(
                        PieceError::Wrong { name, .. }
                        | PieceError::Incomplete { missing: name, .. },
                    ) => {
                        return Err(refusal::timed_out(&name));
                    }
                }
            }
            self.inner.store.insert_many(keep)?;
        }
    }

    /// Make every write durable, then record a clean close. Refused after a failed sync; no
    /// `put` runs meanwhile.
    pub async fn close(&self) -> Result<(), Refused> {
        let _closing = self.inner.closing.write().await;
        self.check_failed()?;
        self.sync().await?;
        self.inner
            .store
            .ds()
            .insert(clean_key(), Bytes::from_static(&[1]));
        self.sync().await?;
        self.inner.clean_on_disk.store(true, Ordering::SeqCst);
        Ok(())
    }
}

/// What `version_copy` found.
enum VersionCopy {
    Found(Bytes),
    Forgotten,
    Mismatch,
    Absent,
}

/// Whether `wire` is a Data at `v` whose `VersionDigest` checks.
fn vd_checks(v: &VersionName, wire: &Bytes) -> bool {
    admissible(wire)
        .ok()
        .and_then(|d| d.content().cloned())
        .is_some_and(|c| version_digest(&v.object_prefix(), &c) == v.digest())
}

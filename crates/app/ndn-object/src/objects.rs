//! M1b: object versions in the `OBJECT` envelope (`docs/specs/object.md`, Objects).

use std::collections::{HashMap, VecDeque};
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;

use bytes::Bytes;
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Name, NameComponent, SignatureType};
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_signer::{Claim, PacketSigner, Signed, StreamKey, StreamLedger};
use ndn_sync::StoreOp;
use parking_lot::Mutex;
use tokio::sync::Semaphore;

use crate::ledger::{LocalLedger, key_digest};
use crate::net::{Net, REPLY_MAX};
use crate::pieces::{
    Assembler, Piece, PieceError, Pieces, Shape, join, piece_name, pieces_base, split,
};
use crate::refusal;
use crate::store::{Inserted, Store, admissible, key, read};
use crate::wire::{
    Blob, Body, Carried, INLINE_MAX, KIND_DATA_MIN, KIND_POL, Object, ObjectRoot, Oid, PARENTS_MAX,
    POL, VALUE_MAX, VERSION_NAME_MAX, VersionName, check_path, decode_object, encode_object,
    envelope, is_for_few, keyword_of, object_prefix, read_version, sha256, version_digest,
    version_name,
};

/// The most drafts in one `put_many`.
const BATCH_MAX: usize = 64;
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
    /// `None`: a new object with a fresh random root (required for a sealed one; a `pol`
    /// draft names its oid, since its stream is its own `pid`).
    pub oid: Option<Oid>,
    pub kind: u64,
    pub parents: Vec<VersionName>,
    /// The governing `pol` version; `None` for a `pol` draft (it carries no `O_POLICY`).
    pub policy: Option<VersionName>,
    /// The claim on this draft's stream: this key's digest, the policy's `pid`, a lane.
    pub claim: Claim,
    pub value: Value,
    /// A sealed version's path, sealed (`O_PATH`); `None` for a plain one, whose name is its
    /// path.
    pub path: Option<Bytes>,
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
    /// An own version, validly signed, at or above its stream's next position: this device
    /// was restored from an old copy. Later versions sign above `seen`.
    RolledBack {
        stream: StreamKey,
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

/// Open writers: (DataStore pointer, signer key).
static WRITERS: Mutex<Vec<(usize, Name)>> = parking_lot::const_mutex(Vec::new());

struct Inner {
    store: Store,
    ledger: Arc<LocalLedger>,
    writer: Name,
    signer: Arc<dyn PacketSigner>,
    own: [u8; 32],
    /// `key_digest(own)`: the signer digest every own version carries in `O_WSEQ`.
    digest: [u8; 32],
    /// Per stream used since open: held from reservation through signing to `apply`.
    order: Mutex<HashMap<StreamKey, Arc<tokio::sync::Mutex<()>>>>,
    /// Taken shared by every `put`, exclusively by `close`.
    closing: tokio::sync::RwLock<()>,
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
    claim: Claim,
    parents: Vec<Name>,
    policy: Option<Name>,
    value: Carried,
    pieces: Option<Pieces>,
    new_root: Option<ObjectRoot>,
}

/// `roots/<root>`: a sealed root used by a version written here.
const ROOT_USED: &[u8] = &[1];
/// `roots/<root>`: a sealed root reserved by `reserve_sealed_root`, no version written yet.
const ROOT_RESERVED: &[u8] = &[2];

fn roots_key(root: &ObjectRoot) -> Name {
    key(
        "roots",
        [NameComponent::generic(Bytes::copy_from_slice(&root.0))],
    )
}

/// The octets of the Data `name` with `content` once a device key named `key` signed it.
fn signed_len(name: &Name, content: &[u8], key: &Name) -> usize {
    DataBuilder::new(name.clone(), content)
        .sign_sync(SignatureType::SignatureEd25519, Some(key), |_| {
            Bytes::from_static(&[0; 64])
        })
        .len()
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

impl Objects {
    /// The writer `writer` of `ledger`'s store, signing through `signer`, whose public key
    /// is `own_ed25519` (its digest goes in every `O_WSEQ`; the ledger must know the key).
    /// Versions the ledger recorded and the store lost are stored again here (L7). A second
    /// open of one store for one key in this process is `FixLocal` 3.
    pub fn open(
        ledger: Arc<LocalLedger>,
        writer: Name,
        signer: Arc<dyn PacketSigner>,
        own_ed25519: [u8; 32],
    ) -> Result<Self, Refused> {
        let o = Self::open_unreplayed(ledger, writer, signer, own_ed25519)?;
        o.replay()?;
        Ok(o)
    }

    /// As [`open`](Self::open), but the versions the ledger recorded and the store lost are
    /// left to the caller (`ndn-policy` admits each through its own judge, then calls
    /// [`replayed`](Self::replayed); L7).
    pub fn open_unreplayed(
        ledger: Arc<LocalLedger>,
        writer: Name,
        signer: Arc<dyn PacketSigner>,
        own_ed25519: [u8; 32],
    ) -> Result<Self, Refused> {
        let digest = key_digest(&own_ed25519);
        if !ledger.knows(&digest) {
            return Err(refusal::local(
                "the ledger does not hold this key, so it cannot verify its versions; open the \
                 LocalLedger with this public key",
            ));
        }
        let store = ledger.store().clone();
        let ptr = Arc::as_ptr(store.ds()) as *const u8 as usize;
        let registered = (ptr, signer.key().clone());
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
                ledger,
                writer,
                signer,
                own: own_ed25519,
                digest,
                order: Mutex::new(HashMap::new()),
                closing: tokio::sync::RwLock::new(()),
                alerts: Mutex::new((VecDeque::new(), 0)),
                joins: Semaphore::new(JOINS_MAX),
                registered,
            }),
        })
    }

    /// Clear the ledger's records of versions the caller stored again after
    /// [`open_unreplayed`](Self::open_unreplayed) (one `apply`).
    pub fn replayed(&self, done: &[(StreamKey, u64)]) {
        let ops = self.inner.ledger.stored(done);
        if !ops.is_empty() {
            self.inner.store.ds().apply(ops);
        }
    }

    /// The version Names stored since the admission sequence number `seq` (own puts, L7
    /// replays and admissions alike, in order; pieces and repeated bytes are not listed), and
    /// the number to pass next time. The sequence is durable.
    pub fn admitted_since(&self, seq: u64) -> (Vec<Name>, u64) {
        self.inner.store.admitted_since(seq)
    }

    /// Store every version the ledger recorded and the store does not hold, in one `apply`
    /// that clears their records (L7).
    fn replay(&self) -> Result<(), Refused> {
        let pend = self.inner.ledger.pending_all()?;
        if pend.is_empty() {
            return Ok(());
        }
        let done: Vec<(StreamKey, u64)> = pend.iter().map(|(s, w, _)| (s.clone(), *w)).collect();
        let extra = self.inner.ledger.stored(&done);
        let wires = pend.into_iter().map(|(_, _, w)| w).collect();
        let (_, displaced) = self
            .inner
            .store
            .commit(Vec::new(), Vec::new(), wires, extra)?;
        for (name, first, other) in displaced {
            self.alert(Alert::Equivocation { name, first, other });
        }
        Ok(())
    }

    /// The store this writes.
    pub fn store(&self) -> &Store {
        &self.inner.store
    }

    /// The ledger this signs through.
    pub fn ledger(&self) -> &Arc<LocalLedger> {
        &self.inner.ledger
    }

    /// The digest of this writer's key, as its streams and `O_WSEQ` name it.
    /// The writer `W` this writes as.
    pub fn writer(&self) -> &Name {
        &self.inner.writer
    }

    pub fn key_digest(&self) -> [u8; 32] {
        self.inner.digest
    }

    /// The order lock of stream `s`.
    fn order(&self, s: &StreamKey) -> Arc<tokio::sync::Mutex<()>> {
        Arc::clone(self.inner.order.lock().entry(s.clone()).or_default())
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
        match (&d.policy, d.kind) {
            (None, k) if k != KIND_POL => {
                return Err(refusal::malformed(
                    "a draft names no policy (only a pol version names none)",
                ));
            }
            (Some(p), KIND_POL) => {
                return Err(refusal::malformed(format_args!(
                    "a pol draft names the policy {}; a pol version carries no O_POLICY",
                    p.name()
                )));
            }
            _ => {}
        }
        let sealed = matches!(d.value, Value::Sealed { .. });
        if let Some(policy) = &d.policy
            && !sealed
            && d.kind >= KIND_DATA_MIN
            && is_for_few(&policy.pid())
        {
            return Err(refusal::in_clear(&policy.pid()));
        }
        if let Some(path) = &d.path {
            if !sealed {
                return Err(refusal::malformed(
                    "a draft that is not sealed gives a sealed path; its path is its name",
                ));
            }
            check_path(path)?;
        }
        let mut new_root = None;
        let oid = if sealed {
            self.sealed_oid(&d)?
        } else {
            match d.oid.clone() {
                Some(oid) => oid,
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
        if let Some(p) = d.parents.iter().find(|p| {
            p.keyword() != keyword
                || p.root() != oid.root
                || p.readable() != oid.readable.as_slice()
                || (keyword == POL && p.writer() != self.inner.writer)
        }) {
            return Err(refusal::malformed(format_args!(
                "parent {} is not an earlier version of this object (same keyword and oid, \
                 and for pol the same writer); name only those",
                p.name()
            )));
        }
        let prefix = object_prefix(&self.inner.writer, keyword, &oid);
        // The VersionDigest component is 34 octets, and the Name's own length may grow by 2.
        let long = prefix.encode_to_tlv().len() + 36;
        if long > VERSION_NAME_MAX {
            return Err(refusal::name_too_long(long, VERSION_NAME_MAX));
        }
        let stream = StreamKey {
            key_digest: self.inner.digest,
            pid: match &d.policy {
                Some(p) => p.pid(),
                None => oid.pid(),
            },
            lane: d.claim.stream.lane,
        };
        if stream != d.claim.stream {
            return Err(refusal::not_claimed(format_args!(
                "the draft's stream (this key, pid {}) is not its claim's (pid {})",
                stream.pid, d.claim.stream.pid
            )));
        }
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
            claim: d.claim,
            parents: d.parents.iter().map(|p| p.name().clone()).collect(),
            policy: d.policy.map(|p| p.name().clone()),
            value: match acl {
                Some(acl) => Carried::Sealed {
                    acl,
                    body,
                    path: d.path,
                },
                None => Carried::Plain(body),
            },
            pieces,
            new_root,
        })
    }

    /// Draw a random root for a new sealed object and record it in `roots/` as reserved: one
    /// parentless sealed `put` may then name it (`oid: Some(Oid { root, readable: [] })`), so
    /// the writer knows the root before `put`. A failed random source is `FixLocal` 1.
    pub fn reserve_sealed_root(&self) -> Result<ObjectRoot, Refused> {
        loop {
            let root = ObjectRoot::random()?;
            // A drawn root already recorded (2^-128) is drawn again, never handed out twice.
            if self
                .inner
                .store
                .swap_record(&roots_key(&root), None, ROOT_RESERVED)
            {
                return Ok(root);
            }
        }
    }

    /// The id of a sealed draft: a fresh random root for a new object, or a reserved unused
    /// one it names (used up here); for a continuation the parents' one root, known here as
    /// sealed (`roots/`, or every held parent sealed).
    fn sealed_oid(&self, d: &Draft) -> Result<Oid, Refused> {
        if d.oid.as_ref().is_some_and(|o| !o.readable.is_empty()) {
            return Err(refusal::sealed_id(
                "the sealed draft has a readable component",
            ));
        }
        let Some(first) = d.parents.first() else {
            let root = match &d.oid {
                None => ObjectRoot::random()?,
                Some(o) => {
                    if !self.inner.store.swap_record(
                        &roots_key(&o.root),
                        Some(ROOT_RESERVED),
                        ROOT_USED,
                    ) {
                        return Err(refusal::sealed_id(
                            "a new sealed object names a root not reserved here, or one \
                             already used (take one from reserve_sealed_root)",
                        ));
                    }
                    o.root
                }
            };
            return Ok(Oid {
                root,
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
            (v.as_ref() == ROOT_USED || v.as_ref() == ROOT_RESERVED).then_some(())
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

    /// Give back the reserved roots `ready` used up: no version of it was put. (A root drawn
    /// here has no record yet.)
    fn unused_roots(&self, ready: &[Ready]) {
        for root in ready.iter().filter_map(|r| r.new_root) {
            let store = &self.inner.store;
            store.swap_record(&roots_key(&root), Some(ROOT_USED), ROOT_RESERVED);
        }
    }

    async fn put_inner(&self, ds: Vec<Draft>, many: bool) -> Result<Vec<VersionName>, Refused> {
        let ledger = &self.inner.ledger;
        ledger.check_failed()?;
        let ready = ds
            .into_iter()
            .map(|d| self.prepare(d))
            .collect::<Result<Vec<_>, _>>()?;
        // One claim per stream, in stream order (the order locks are taken in it).
        let mut claims: Vec<Claim> = Vec::new();
        for r in &ready {
            match claims.iter().find(|c| c.stream == r.claim.stream) {
                Some(c) if *c != r.claim => {
                    return Err(refusal::not_claimed(
                        "two drafts of one batch name two claims on one stream",
                    ));
                }
                Some(_) => {}
                None => claims.push(r.claim.clone()),
            }
        }
        claims.sort_by(|a, b| a.stream.cmp(&b.stream));
        let at = |s: &StreamKey| {
            claims
                .iter()
                .position(|c| c.stream == *s)
                .unwrap_or_default()
        };
        let locks: Vec<_> = claims.iter().map(|c| self.order(&c.stream)).collect();
        let _open = self.inner.closing.read().await;
        let mut order = Vec::with_capacity(locks.len());
        for l in &locks {
            order.push(l.lock().await);
        }
        loop {
            // The envelopes, at the positions a reservation will give, WPREV chained through the
            // batch (L5).
            let from = (claims.iter())
                .map(|c| ledger.next_of(&c.stream))
                .collect::<Result<Vec<_>, _>>()?;
            let (mut next, mut prev): (Vec<u64>, Vec<Option<Name>>) = from.iter().cloned().unzip();
            let mut builders = Vec::with_capacity(ready.len());
            let mut names = Vec::with_capacity(ready.len());
            let mut pos = Vec::with_capacity(ready.len());
            for r in &ready {
                let i = at(&r.claim.stream);
                let o = Object {
                    kind: r.kind,
                    parents: r.parents.clone(),
                    policy: r.policy.clone(),
                    signer: self.inner.digest,
                    lane: r.claim.stream.lane,
                    seq: next[i],
                    wprev: prev[i].clone(),
                    value: r.value.clone(),
                };
                let content = encode_object(&o);
                let name = version_name(r.prefix.clone(), &content);
                // Only a path is held to one packet: it is what a version can do without.
                if matches!(r.value, Carried::Sealed { path: Some(_), .. }) {
                    let key = self.inner.signer.key();
                    let len = signed_len(&name, &content, key);
                    if len > REPLY_MAX {
                        self.unused_roots(&ready);
                        return Err(refusal::path_too_long(len, REPLY_MAX));
                    }
                }
                pos.push(next[i]);
                next[i] += 1;
                prev[i] = Some(name.clone());
                builders.push(DataBuilder::new(name.clone(), &content));
                names.push(VersionName::parse(name)?);
            }
            // Positions, durable before anything is signed (L3).
            let mut res = Vec::with_capacity(claims.len());
            for c in &claims {
                let n = ready.iter().filter(|r| r.claim.stream == c.stream).count();
                res.push(ledger.reserve(c, n as u8).await?);
            }
            // An own version admitted meanwhile moved a stream (L8).
            if (res.iter().zip(&from))
                .any(|(r, (first, wprev))| r.first != *first || r.wprev != *wprev)
            {
                continue;
            }
            let signed = if many {
                self.inner.signer.sign_many(builders).await
            } else {
                let b = builders.pop().unwrap_or_else(|| unreachable!());
                self.inner.signer.sign(b).await.map(|wire| vec![wire])
            };
            let signed = match signed {
                Ok(signed) => signed,
                Err(e) => {
                    self.unused_roots(&ready);
                    ledger.unused(&res)?;
                    return Err(e);
                }
            };
            // Pieces first: content-addressed, so a kill before the versions leaves a
            // recorded version's value whole (L7).
            let pieces: Vec<Piece> = ready
                .iter()
                .flat_map(|r| r.pieces.iter().flat_map(|p| p.packets.iter().cloned()))
                .collect();
            if !pieces.is_empty() {
                self.inner
                    .store
                    .commit(pieces, Vec::new(), Vec::new(), Vec::new())?;
            }
            let mut batches: Vec<(Claim, Vec<Signed>)> =
                claims.iter().map(|c| (c.clone(), Vec::new())).collect();
            let mut done = Vec::with_capacity(ready.len());
            for ((r, &w), (v, wire)) in ready.iter().zip(&pos).zip(names.iter().zip(&signed)) {
                batches[at(&r.claim.stream)].1.push(Signed {
                    wseq: w,
                    name: v.name().clone(),
                    wire: wire.clone(),
                });
                done.push((r.claim.stream.clone(), w));
            }
            // Recorded before stored (L6), in one apply over every stream.
            let ops = match ledger.signed_ops(&batches) {
                Ok(ops) => ops,
                Err(e) if e.reason == Reason::new(NextStep::FixRequest, 35) => {
                    // An own version admitted meanwhile passed a position (L8): position
                    // and sign again.
                    let mut passed = false;
                    for (c, r) in claims.iter().zip(&res) {
                        passed |= ledger.last_wseq(&c.stream)? >= r.first;
                    }
                    if passed {
                        continue;
                    }
                    return Err(e);
                }
                Err(e) => return Err(e),
            };
            self.inner.store.ds().apply(ops);
            let mut extra = ledger.stored(&done);
            for r in &ready {
                if let Some(root) = &r.new_root {
                    extra.push(StoreOp::Insert(
                        roots_key(root),
                        Bytes::from_static(ROOT_USED),
                    ));
                }
            }
            let (_, displaced) = self
                .inner
                .store
                .commit(Vec::new(), Vec::new(), signed, extra)?;
            for (name, first, other) in displaced {
                self.alert(Alert::Equivocation { name, first, other });
            }
            drop(order);
            return Ok(names);
        }
    }

    /// Decode, check (no authority) and store a version; raise `Equivocation` and
    /// `RolledBack` alerts.
    pub fn admit(&self, wire: Bytes) -> Result<Admitted, Refused> {
        self.admit_checked(wire, None)
    }

    /// As [`admit`](Self::admit), for a caller whose authentication already verified
    /// `wire`'s signature under the Ed25519 key whose SHA-256 is `verified_under` (a
    /// policy layer's step 2): when that is this writer's key, the own-version check
    /// takes it instead of verifying the signature again; any other digest verifies as
    /// `admit` does.
    pub fn admit_authenticated(
        &self,
        wire: Bytes,
        verified_under: &[u8; 32],
    ) -> Result<Admitted, Refused> {
        self.admit_checked(wire, Some(verified_under))
    }

    fn admit_checked(
        &self,
        wire: Bytes,
        verified_under: Option<&[u8; 32]>,
    ) -> Result<Admitted, Refused> {
        let (data, v, o) = read_version(&wire)?;
        // Everything that can refuse runs before the version is stored.
        let own_key = data
            .sig_info()
            .and_then(|s| s.key_locator_name())
            .is_some_and(|k| *k == *self.inner.signer.key());
        let own = if v.writer() == self.inner.writer
            && own_key
            && o.signer == self.inner.digest
            && (verified_under == Some(&self.inner.digest)
                || ndn_crypto_core::verify_data_ed25519(&wire, &self.inner.own))
        {
            let stream = StreamKey {
                key_digest: self.inner.digest,
                pid: match &o.policy {
                    Some(p) => VersionName::parse(p.clone())?.pid(),
                    None => v.pid(),
                },
                lane: o.lane,
            };
            // Reads the stream's records now, so damage refuses before storing.
            self.inner.ledger.last_wseq(&stream)?;
            Some(stream)
        } else {
            None
        };
        let admitted = match self.inner.store.insert(wire.clone())? {
            Inserted::New => {
                if own.is_some() {
                    self.inner.store.note_unsynced(v.name());
                }
                Admitted::New(v.clone())
            }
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
        if let Some(stream) = own
            && let Some(reserved) = self.inner.ledger.seen(&stream, o.seq, v.name())?
        {
            self.alert(Alert::RolledBack {
                stream,
                reserved,
                seen: o.seq,
            });
        }
        Ok(admitted)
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
                        found = VersionCopy::Forgotten(e);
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
                        VersionCopy::Forgotten(e) => e,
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
                ..
            } => return Ok(Value::Sealed { acl, ct }),
            Carried::Plain(Body::Blob(b)) => (b, None),
            Carried::Sealed {
                acl,
                body: Body::Blob(b),
                ..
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
        let (payload, digest) = match (self.join_local(&prefix, &blob), net) {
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
                        (Some(f), None) | (_, Some(f)) => refusal::forgotten(&missing, &f.holders),
                    },
                );
            }
        };
        if digest != blob.payload {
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

    /// Fetch from `net` what isn't here of `v` and the pieces of its value, a few at a time: the
    /// value isn't joined, so however long it is it takes no room in memory. One that was
    /// forgotten stays so.
    pub async fn bring(&self, v: &VersionName, net: &Net) -> Result<(), Refused> {
        if !matches!(self.version_copy(v)?, VersionCopy::Found(_)) {
            self.fetch(net, v).await?;
        }
        if self.lacks(v)?.is_none() {
            return Ok(());
        }
        let VersionCopy::Found(wire) = self.version_copy(v)? else {
            return Err(refusal::incomplete(v.name()));
        };
        let data = admissible(&wire)?;
        let o = decode_object(data.content().unwrap_or(&Bytes::new()))?;
        let (Carried::Plain(body) | Carried::Sealed { body, .. }) = o.value;
        match body {
            Body::Inline(_) => Ok(()),
            Body::Blob(blob) => self.assemble(net, &v.object_prefix(), &blob).await,
        }
    }

    /// How many octets the value of the held version `v` has, if it is in pieces and one of
    /// them isn't here; `None` for one that is whole, isn't held, or was forgotten. Which
    /// pieces there are is looked up, and none is read.
    pub fn lacks(&self, v: &VersionName) -> Result<Option<u64>, Refused> {
        let store = &self.inner.store;
        let VersionCopy::Found(wire) = self.version_copy(v)? else {
            return Ok(None);
        };
        let Some((size, payload)) = envelope(&wire)?.blob else {
            return Ok(None);
        };
        let full = v.name().clone().append_implicit_digest(sha256(&wire));
        if store.forgotten(&full)?.is_some() {
            return Ok(None);
        }
        let base = pieces_base(&v.object_prefix(), &payload);
        for kind in Shape::of(size.min(VALUE_MAX)).kinds() {
            if store.copies(&piece_name(&base, kind))?.is_empty() {
                return Ok(Some(size));
            }
        }
        Ok(None)
    }

    /// The payload joined from the store and its SHA-256, computed as it was joined.
    fn join_local(&self, prefix: &Name, blob: &Blob) -> Result<(Vec<u8>, [u8; 32]), PieceError> {
        let ds = self.inner.store.ds();
        join(prefix, blob, |full| ds.get(full), |full| ds.contains(full))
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
                match held.map(|w| asm.offer(kind, &name, &w)) {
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
            for ((kind, name, _), wire) in need.into_iter().zip(got) {
                let wire = wire?;
                match asm.offer(kind, &name, &wire) {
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
        self.inner.ledger.close().await
    }
}

/// What `version_copy` found.
enum VersionCopy {
    Found(Bytes),
    /// Forgotten here: the store's `Forgotten` refusal.
    Forgotten(Refused),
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

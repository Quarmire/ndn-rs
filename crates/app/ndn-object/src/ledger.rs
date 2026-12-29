//! The writer ledger (`docs/specs/object.md`, Ledger; SHAPES-DATA-CORE §13.3, rules L1–L10):
//! claims on streams, reservations never reused, and the record of signed versions before
//! they are stored. Stage 2's inline reservation (`reserve.rs`, `objects.rs`) lifted out.
//!
//! A stream is (SHA-256 of the signing key, `pid`, lane). Records, local and never served:
//! `ledger/r/<stream>` = `R` u64; `ledger/last/<stream>` = wseq u64 ‖ Name TLV (0 and the
//! empty Name before the first version; written with `R`, so one without the other is
//! damage); `ledger/claim/<stream>` = epoch u64 ‖ instance 16 ‖ live u8;
//! `ledger/open/<stream>/<first>` = n u8 ‖ epoch u64; `ledger/pend/<stream>/<wseq>` = wire.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use ndn_packet::{Name, NameComponent};
use ndn_refusal::Refused;
use ndn_signer::{BoxFuture, Claim, Reservation, Signed, StreamKey, StreamLedger};
use ndn_sync::{DataStore, StoreOp};
use parking_lot::Mutex;

use crate::refusal;
use crate::store::{Store, admissible, key, read, tlv_component};
use crate::wire::{VersionName, decode_object, sha256};

/// How far `R` moves past the last position reserved or seen.
const RESERVE_STEP: u64 = 64;
/// The most positions of one reservation.
const N_MAX: u8 = 64;
/// The most open reservations of one claim.
const OPEN_MAX: usize = 4;
/// The most live claims of one instance.
const CLAIMS_MAX: usize = 16;
/// The highest position of a stream.
const TOP: u64 = 1 << 63;
/// How long a reservation's ticket holds (L9).
const TICKET_MS: u64 = 60_000;
/// Lanes per (key, `pid`).
const LANES: u32 = 1 << 16;

/// The digest a stream, a cut and `O_WSEQ` name a key by: SHA-256 of the raw 32-octet
/// Ed25519 public key.
pub fn key_digest(ed25519: &[u8; 32]) -> [u8; 32] {
    sha256(ed25519)
}

/// The last position of a stream and the version signed there.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Last {
    pub wseq: u64,
    pub name: Option<Name>,
}

/// One stream as this process holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Stream {
    /// `R` behind a returned sync: positions up to it may be issued.
    pub r_durable: u64,
    /// The highest `R` written, synced or not; never written lower.
    pub r_written: u64,
    /// The next position to issue.
    pub next: u64,
    pub last: Last,
    /// The next version names no `WPREV` (an unclean open, L5).
    pub gap: bool,
}

impl Stream {
    /// What the next version names as its `WPREV`.
    fn wprev(&self) -> Option<Name> {
        if self.gap {
            None
        } else {
            self.last.name.clone()
        }
    }

    fn from_records(rec: Option<(u64, Last)>, gap: bool) -> Stream {
        match rec {
            Some((r, last)) => Stream {
                r_durable: r,
                r_written: r,
                next: r.max(last.wseq) + 1,
                last,
                gap,
            },
            None => Stream {
                r_durable: 0,
                r_written: 0,
                next: 1,
                last: Last::default(),
                gap: false,
            },
        }
    }
}

/// A claim record and what this process keeps beside it.
#[derive(Clone, Debug)]
struct ClaimRec {
    epoch: u64,
    instance: [u8; 16],
    live: bool,
    /// Open reservations: (first, n).
    open: Vec<(u64, u8)>,
    /// When last used (least recently used goes first).
    used: u64,
}

#[derive(Default)]
struct State {
    streams: HashMap<StreamKey, Stream>,
    claims: HashMap<StreamKey, ClaimRec>,
    tick: u64,
}

/// The ledger of one store's writer streams. `Objects` holds it; it is also the
/// [`StreamLedger`] a stage-7 service offers.
pub struct LocalLedger {
    store: Store,
    /// The keys whose versions `signed` verifies, by digest.
    keys: HashMap<[u8; 32], [u8; 32]>,
    st: Mutex<State>,
    /// Serialises the verbs that write and sync.
    verbs: tokio::sync::Mutex<()>,
    /// No `clean` record at open.
    unclean: bool,
    /// Streams whose `pend/` records at open end at their `last`: replayed, so no gap.
    replayed: HashMap<StreamKey, u64>,
    clean_on_disk: AtomicBool,
    lanes: std::sync::atomic::AtomicU32,
}

impl std::fmt::Debug for LocalLedger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalLedger").finish_non_exhaustive()
    }
}

// -- Records --------------------------------------------------------------------------------

fn generic(b: &[u8]) -> NameComponent {
    NameComponent::generic(Bytes::copy_from_slice(b))
}

pub(crate) fn rec_key(kind: &'static str, s: &StreamKey, at: Option<u64>) -> Name {
    let mut parts = vec![
        generic(kind.as_bytes()),
        generic(&s.key_digest),
        tlv_component(&s.pid),
        generic(&s.lane.to_be_bytes()),
    ];
    if let Some(at) = at {
        parts.push(generic(&at.to_be_bytes()));
    }
    key("ledger", parts)
}

fn kind_prefix(kind: &'static str) -> Name {
    key("ledger", [generic(kind.as_bytes())])
}

/// The stream (and position, when `at`) a record key names below `kind_prefix(kind)`.
fn parse_key(kind: &'static str, k: &Name, at: bool) -> Option<(StreamKey, u64)> {
    let rest = k.components().get(kind_prefix(kind).len()..)?;
    let (s, w) = match (rest, at) {
        ([d, p, l], false) => ((d, p, l), 0),
        ([d, p, l, w], true) => (
            (d, p, l),
            u64::from_be_bytes(w.value.as_ref().try_into().ok()?),
        ),
        _ => return None,
    };
    Some((
        StreamKey {
            key_digest: s.0.value.as_ref().try_into().ok()?,
            pid: Name::decode_from_tlv(s.1.value.clone()).ok()?,
            lane: u16::from_be_bytes(s.2.value.as_ref().try_into().ok()?),
        },
        w,
    ))
}

/// The `clean` record: written by `close`, removed before the next position is issued.
pub(crate) fn clean_key() -> Name {
    key("clean", [])
}

pub(crate) fn stream_ops(s: &StreamKey, r: u64, last: &Last) -> [StoreOp; 2] {
    let mut l = last.wseq.to_be_bytes().to_vec();
    l.extend_from_slice(&last.name.clone().unwrap_or_else(Name::root).encode_to_tlv());
    [
        StoreOp::Insert(
            rec_key("r", s, None),
            Bytes::copy_from_slice(&r.to_be_bytes()),
        ),
        StoreOp::Insert(rec_key("last", s, None), Bytes::from(l)),
    ]
}

fn decode_last(v: &Bytes) -> Option<Last> {
    let wseq = u64::from_be_bytes(v.get(..8)?.try_into().ok()?);
    let name = Name::decode_from_tlv(v.slice(8..)).ok()?;
    match (wseq, name.is_empty()) {
        (0, true) => Some(Last::default()),
        (w, false) if w > 0 => Some(Last {
            wseq: w,
            name: Some(name),
        }),
        _ => None,
    }
}

/// The `R` and `last` of one stream, read by key (a scan is only ever a hint): `None` when
/// neither is held; one without the other, or either unreadable, is `FixLocal` 1.
pub(crate) fn read_stream(
    ds: &dyn DataStore,
    s: &StreamKey,
) -> Result<Option<(u64, Last)>, Refused> {
    let (rk, lk) = (rec_key("r", s, None), rec_key("last", s, None));
    let r = read(ds, &rk, "ledger R record", |v| {
        Some(u64::from_be_bytes(v.as_ref().try_into().ok()?))
    })?;
    let l = read(ds, &lk, "ledger last record", decode_last)?;
    match (r, l) {
        (Some(r), Some(l)) => Ok(Some((r, l))),
        (None, None) => Ok(None),
        (Some(_), None) => Err(refusal::corrupt(&lk, "missing ledger last record beside R")),
        (None, Some(_)) => Err(refusal::corrupt(&rk, "missing ledger R record beside last")),
    }
}

fn claim_value(r: &ClaimRec) -> Bytes {
    let mut v = r.epoch.to_be_bytes().to_vec();
    v.extend_from_slice(&r.instance);
    v.push(u8::from(r.live));
    Bytes::from(v)
}

fn decode_claim(v: &Bytes) -> Option<ClaimRec> {
    if v.len() != 25 || v[24] > 1 {
        return None;
    }
    Some(ClaimRec {
        epoch: u64::from_be_bytes(v[..8].try_into().ok()?),
        instance: v[8..24].try_into().ok()?,
        live: v[24] == 1,
        open: Vec::new(),
        used: 0,
    })
}

fn read_claim(ds: &dyn DataStore, s: &StreamKey) -> Result<Option<ClaimRec>, Refused> {
    read(
        ds,
        &rec_key("claim", s, None),
        "ledger claim record",
        decode_claim,
    )
}

fn decode_open(v: &Bytes) -> Option<(u8, u64)> {
    (v.len() == 9).then(|| {
        (
            v[0],
            u64::from_be_bytes(v[1..].try_into().unwrap_or_default()),
        )
    })
}

/// The store's blocking `sync`, on the blocking pool unless it returns at once.
pub(crate) async fn sync(store: &Store) -> Result<(), Refused> {
    #[cfg(not(target_arch = "wasm32"))]
    if !store.ds().sync_is_immediate() {
        let s = store.clone();
        return tokio::task::spawn_blocking(move || s.sync())
            .await
            .map_err(|e| store.sync_failed(&format!("it did not finish: {e}")))?;
    }
    store.sync()
}

fn now_ms() -> u64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

impl LocalLedger {
    /// The ledger of `store`, verifying `signed` versions under `keys` (raw Ed25519 public
    /// keys). Every live claim's epoch moves once (closing its reservations). Damaged or
    /// half-present records, and stage 2's `reserve/` or `last/` records, are `FixLocal` 1.
    pub fn open(store: Store, keys: &[[u8; 32]]) -> Result<LocalLedger, Refused> {
        let ds = &**store.ds();
        for old in ["reserve", "last"] {
            if !ds.scan_under(&key(old, []), 1).is_empty() {
                return Err(refusal::local(format_args!(
                    "this store holds {old}/ records of the stage-2 layout, which the ledger \
                     does not read; start a new store (stage-2 stores are not converted)"
                )));
            }
        }
        let clean = read(ds, &clean_key(), "clean record", |v| {
            (v.as_ref() == [1]).then_some(())
        })?
        .is_some();
        // A scan finds damage early; every stream is read by key when first used.
        for kind in ["r", "last"] {
            for (k, _) in ds.scan_under(&kind_prefix(kind), 0) {
                let (s, _) =
                    parse_key(kind, &k, false).ok_or_else(|| refusal::corrupt(&k, "ledger key"))?;
                read_stream(ds, &s)?.ok_or_else(|| {
                    refusal::corrupt(&k, "ledger stream record listed but unreadable")
                })?;
            }
        }
        let mut ops = Vec::new();
        let mut st = State::default();
        for (k, _) in ds.scan_under(&kind_prefix("claim"), 0) {
            let (s, _) =
                parse_key("claim", &k, false).ok_or_else(|| refusal::corrupt(&k, "ledger key"))?;
            let mut rec = read_claim(ds, &s)?
                .ok_or_else(|| refusal::corrupt(&k, "ledger claim record listed but unreadable"))?;
            if rec.live {
                rec.epoch += 1;
                ops.push(StoreOp::Insert(k.clone(), claim_value(&rec)));
            }
            st.claims.insert(s, rec);
        }
        for (k, v) in ds.scan_under(&kind_prefix("open"), 0) {
            parse_key("open", &k, true)
                .zip(decode_open(&v))
                .ok_or_else(|| refusal::corrupt(&k, "ledger open-reservation record"))?;
            ops.push(StoreOp::Remove(k));
        }
        let mut replayed: HashMap<StreamKey, u64> = HashMap::new();
        for (k, v) in ds.scan_under(&kind_prefix("pend"), 0) {
            let (s, w) =
                parse_key("pend", &k, true).ok_or_else(|| refusal::corrupt(&k, "ledger key"))?;
            admissible(&v).map_err(|_| refusal::corrupt(&k, "ledger pending version"))?;
            let top = replayed.entry(s).or_default();
            *top = (*top).max(w);
        }
        if !ops.is_empty() {
            ds.apply(ops);
            store.sync()?;
        }
        Ok(LocalLedger {
            keys: keys.iter().map(|k| (key_digest(k), *k)).collect(),
            store,
            st: Mutex::new(st),
            verbs: tokio::sync::Mutex::new(()),
            unclean: !clean,
            replayed,
            clean_on_disk: AtomicBool::new(clean),
            lanes: std::sync::atomic::AtomicU32::new(LANES),
        })
    }

    /// The store this ledger writes.
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Whether `signed` can verify versions of the key with this digest.
    pub fn knows(&self, key_digest: &[u8; 32]) -> bool {
        self.keys.contains_key(key_digest)
    }

    /// The stream's last position.
    pub(crate) fn last_wseq(&self, s: &StreamKey) -> Result<u64, Refused> {
        let mut st = self.st.lock();
        Ok(self.stream(&mut st, s)?.last.wseq)
    }

    /// What the next reservation of `s` begins at, and the `WPREV` it gives.
    pub(crate) fn next_of(&self, s: &StreamKey) -> Result<(u64, Option<Name>), Refused> {
        let mut st = self.st.lock();
        let s = self.stream(&mut st, s)?;
        Ok((s.next, s.wprev()))
    }

    /// Test hook: lanes per (key, `pid`).
    #[cfg(test)]
    pub(crate) fn set_lanes(&self, n: u32) {
        self.lanes.store(n, Ordering::SeqCst);
    }

    /// Test hook: a stream's state.
    #[cfg(test)]
    pub(crate) fn state(&self, s: &StreamKey) -> Result<Stream, Refused> {
        let mut st = self.st.lock();
        Ok(self.stream(&mut st, s)?.clone())
    }

    pub(crate) fn check_failed(&self) -> Result<(), Refused> {
        self.store.check_failed()
    }

    async fn sync(&self) -> Result<(), Refused> {
        sync(&self.store).await
    }

    /// The stream `s`, read from its records by key the first time.
    fn stream<'a>(&self, st: &'a mut State, s: &StreamKey) -> Result<&'a mut Stream, Refused> {
        if !st.streams.contains_key(s) {
            let rec = read_stream(&**self.store.ds(), s)?;
            let replayed = matches!((&rec, self.replayed.get(s)),
                (Some((_, last)), Some(top)) if *top == last.wseq);
            let fresh = Stream::from_records(rec, self.unclean && !replayed);
            st.streams.insert(s.clone(), fresh);
        }
        Ok(st.streams.get_mut(s).unwrap_or_else(|| unreachable!()))
    }

    /// The claim record of `s`, read by key the first time it is held. A live record first
    /// read here (a store that cannot scan) gets the epoch move `open` gives the others.
    fn claim_rec<'a>(
        &self,
        st: &'a mut State,
        s: &StreamKey,
    ) -> Result<Option<&'a mut ClaimRec>, Refused> {
        if !st.claims.contains_key(s) {
            match read_claim(&**self.store.ds(), s)? {
                Some(mut rec) => {
                    if rec.live {
                        rec.epoch += 1;
                        self.store
                            .ds()
                            .insert(rec_key("claim", s, None), claim_value(&rec));
                    }
                    st.claims.insert(s.clone(), rec);
                }
                None => return Ok(None),
            }
        }
        Ok(st.claims.get_mut(s))
    }

    /// `c` is live at its epoch for its instance, else `FixLocal` 32.
    fn check(&self, st: &mut State, c: &Claim) -> Result<(), Refused> {
        st.tick += 1;
        let tick = st.tick;
        match self.claim_rec(st, &c.stream)? {
            Some(r) if r.live && r.epoch == c.epoch && r.instance == c.instance => {
                r.used = tick;
                Ok(())
            }
            _ => Err(refusal::lapsed()),
        }
    }

    /// The writes that close `rec`'s reservations at or below `upto`.
    fn close_upto(rec: &mut ClaimRec, s: &StreamKey, upto: u64, ops: &mut Vec<StoreOp>) {
        rec.open.retain(|&(first, n)| {
            let done = first + u64::from(n) - 1 <= upto;
            if done {
                ops.push(StoreOp::Remove(rec_key("open", s, Some(first))));
            }
            !done
        });
    }

    fn lapse(rec: &mut ClaimRec, s: &StreamKey, ops: &mut Vec<StoreOp>) {
        rec.live = false;
        for (first, _) in rec.open.drain(..) {
            ops.push(StoreOp::Remove(rec_key("open", s, Some(first))));
        }
        ops.push(StoreOp::Insert(rec_key("claim", s, None), claim_value(rec)));
    }

    async fn claim_inner(
        &self,
        key_digest: [u8; 32],
        pid: &Name,
        instance: [u8; 16],
    ) -> Result<Claim, Refused> {
        let _v = self.verbs.lock().await;
        self.check_failed()?;
        let claim = {
            let mut st = self.st.lock();
            st.tick += 1;
            let tick = st.tick;
            let held = st.claims.iter_mut().find(|(s, r)| {
                r.live && r.instance == instance && s.key_digest == key_digest && s.pid == *pid
            });
            if let Some((s, r)) = held {
                r.used = tick;
                return Ok(Claim {
                    stream: s.clone(),
                    epoch: r.epoch,
                    instance,
                });
            }
            let mut ops = Vec::new();
            let mine = st
                .claims
                .iter()
                .filter(|(_, r)| r.live && r.instance == instance)
                .count();
            if mine >= CLAIMS_MAX {
                let lru = st
                    .claims
                    .iter_mut()
                    .filter(|(_, r)| r.live && r.instance == instance && r.open.is_empty())
                    .min_by_key(|(_, r)| r.used)
                    .ok_or_else(refusal::claims_full)?;
                Self::lapse(lru.1, lru.0, &mut ops);
            }
            let lanes = self.lanes.load(Ordering::SeqCst);
            let mut taken = None;
            for lane in 0..lanes {
                let s = StreamKey {
                    key_digest,
                    pid: pid.clone(),
                    lane: lane as u16,
                };
                let epoch = match self.claim_rec(&mut st, &s)? {
                    // This instance's live claim, found by key (a store that cannot scan).
                    Some(r) if r.live && r.instance == instance => {
                        r.used = tick;
                        taken = Some((s, r.epoch, false));
                        break;
                    }
                    Some(r) if r.live => continue,
                    Some(r) => r.epoch + 1,
                    None => 1,
                };
                taken = Some((s, epoch, true));
                break;
            }
            let (s, epoch, new) = taken.ok_or_else(refusal::lanes_full)?;
            if new {
                let rec = ClaimRec {
                    epoch,
                    instance,
                    live: true,
                    open: Vec::new(),
                    used: tick,
                };
                ops.push(StoreOp::Insert(
                    rec_key("claim", &s, None),
                    claim_value(&rec),
                ));
                st.claims.insert(s.clone(), rec);
            }
            if !ops.is_empty() {
                self.store.ds().apply(ops);
            }
            Claim {
                stream: s,
                epoch,
                instance,
            }
        };
        self.sync().await?;
        Ok(claim)
    }

    async fn reserve_inner(&self, c: &Claim, n: u8) -> Result<Reservation, Refused> {
        let _v = self.verbs.lock().await;
        self.check_failed()?;
        if !(1..=N_MAX).contains(&n) {
            return Err(refusal::bad_count(n));
        }
        let (res, need) = {
            let mut st = self.st.lock();
            self.check(&mut st, c)?;
            let open = self
                .claim_rec(&mut st, &c.stream)?
                .map_or(0, |r| r.open.len());
            if open >= OPEN_MAX {
                return Err(refusal::reservations_full());
            }
            let mut ops = Vec::new();
            let s = self.stream(&mut st, &c.stream)?;
            let first = s.next;
            let top = first + u64::from(n) - 1;
            if top > TOP {
                return Err(refusal::exhausted());
            }
            s.next = top + 1;
            let mut need = None;
            if top > s.r_durable {
                if top > s.r_written {
                    s.r_written = s.r_written.max(top + RESERVE_STEP);
                    ops.extend(stream_ops(&c.stream, s.r_written, &s.last));
                }
                need = Some(s.r_written);
            }
            let wprev = s.wprev();
            if self.clean_on_disk.load(Ordering::SeqCst) {
                ops.push(StoreOp::Remove(clean_key()));
                need = need.or(Some(0));
            }
            let mut v = vec![n];
            v.extend_from_slice(&c.epoch.to_be_bytes());
            ops.push(StoreOp::Insert(
                rec_key("open", &c.stream, Some(first)),
                Bytes::from(v),
            ));
            if let Some(r) = self.claim_rec(&mut st, &c.stream)? {
                r.open.push((first, n));
            }
            self.store.ds().apply(ops);
            let res = Reservation {
                claim: c.clone(),
                first,
                n,
                wprev,
                not_after_ms: now_ms() + TICKET_MS,
            };
            (res, need)
        };
        if let Some(r) = need {
            self.sync().await?;
            self.clean_on_disk.store(false, Ordering::SeqCst);
            let mut st = self.st.lock();
            let s = self.stream(&mut st, &c.stream)?;
            s.r_durable = s.r_durable.max(r);
        }
        Ok(res)
    }

    /// Why `v` cannot be recorded on `c`'s stream after `prev` at `lastw`, if it cannot.
    fn check_version(
        &self,
        c: &Claim,
        v: &Signed,
        prev: &Option<Name>,
        lastw: u64,
        open: &[(u64, u8)],
    ) -> Result<(), Refused> {
        let bad = |why: &str| refusal::not_recordable(&v.name, why);
        let data = admissible(&v.wire).map_err(|_| bad("is not an admissible Data"))?;
        if *data.name != v.name {
            return Err(bad("is not the Data given"));
        }
        let pk = self.keys.get(&c.stream.key_digest).ok_or_else(|| {
            bad("cannot be verified: the ledger holds no key with the claim's digest")
        })?;
        if !ndn_crypto_core::verify_data_ed25519(&v.wire, pk) {
            return Err(bad("does not verify under the claim's key"));
        }
        let name = VersionName::parse(v.name.clone()).map_err(|_| bad("is not a version Name"))?;
        let o = decode_object(data.content().unwrap_or(&Bytes::new()))
            .map_err(|_| bad("is not a well-formed OBJECT"))?;
        if o.signer != c.stream.key_digest {
            return Err(bad(
                "names another signer digest in O_WSEQ than the claim's key",
            ));
        }
        if o.lane != c.stream.lane || o.seq != v.wseq {
            return Err(bad("is at another lane or position than given"));
        }
        let pid = match &o.policy {
            Some(p) => VersionName::parse(p.clone())
                .map_err(|_| bad("names no pol version"))?
                .pid(),
            None => name.pid(),
        };
        if pid != c.stream.pid {
            return Err(bad("is of another pid than the claim's"));
        }
        if !open
            .iter()
            .any(|&(f, n)| v.wseq >= f && v.wseq < f + u64::from(n))
        {
            return Err(bad("is outside the claim's open reservations"));
        }
        if v.wseq <= lastw {
            return Err(bad("is not above the stream's last position"));
        }
        if o.wprev != *prev {
            return Err(bad("names another WPREV than the stream's last"));
        }
        Ok(())
    }

    /// The writes recording every batch (L6): `pend/` per version, and each stream's `last`
    /// at its highest, for the caller to put in **one** `apply` before it stores any of
    /// them. Each version is verified under its claim's key (L5); one refused refuses all
    /// and changes nothing.
    pub fn signed_ops(&self, batches: &[(Claim, Vec<Signed>)]) -> Result<Vec<StoreOp>, Refused> {
        self.check_failed()?;
        let mut st = self.st.lock();
        let mut plans: Vec<(&Claim, u64, Name)> = Vec::new();
        for (c, batch) in batches {
            self.check(&mut st, c)?;
            let Some(first) = batch.first() else {
                continue;
            };
            if plans.iter().any(|(p, ..)| p.stream == c.stream) {
                return Err(refusal::not_recordable(
                    &first.name,
                    "is in a second batch of one stream",
                ));
            }
            let s = self.stream(&mut st, &c.stream)?;
            let (mut prev, mut lastw) = (s.wprev(), s.last.wseq);
            let open = self
                .claim_rec(&mut st, &c.stream)?
                .map(|r| r.open.clone())
                .unwrap_or_default();
            for v in batch {
                self.check_version(c, v, &prev, lastw, &open)?;
                prev = Some(v.name.clone());
                lastw = v.wseq;
            }
            plans.push((c, lastw, prev.unwrap_or_else(|| unreachable!())));
        }
        let mut ops = Vec::new();
        for (c, batch) in batches {
            for v in batch {
                ops.push(StoreOp::Insert(
                    rec_key("pend", &c.stream, Some(v.wseq)),
                    v.wire.clone(),
                ));
            }
        }
        for (c, lastw, name) in plans {
            let s = self.stream(&mut st, &c.stream)?;
            s.last = Last {
                wseq: lastw,
                name: Some(name),
            };
            s.gap = false;
            s.next = s.next.max(lastw + 1);
            ops.extend(stream_ops(&c.stream, s.r_written, &s.last));
            if let Some(r) = self.claim_rec(&mut st, &c.stream)? {
                Self::close_upto(r, &c.stream, lastw, &mut ops);
            }
        }
        Ok(ops)
    }

    /// The writes removing the `pend/` records of versions now stored (L7), for the `apply`
    /// that stores them.
    pub fn stored(&self, done: &[(StreamKey, u64)]) -> Vec<StoreOp> {
        done.iter()
            .map(|(s, w)| StoreOp::Remove(rec_key("pend", s, Some(*w))))
            .collect()
    }

    /// Every recorded version not yet stored, by stream and position (L7).
    pub fn pending_all(&self) -> Result<Vec<(StreamKey, u64, Bytes)>, Refused> {
        let mut out = Vec::new();
        for (k, v) in self.store.ds().scan_under(&kind_prefix("pend"), 0) {
            let (s, w) =
                parse_key("pend", &k, true).ok_or_else(|| refusal::corrupt(&k, "ledger key"))?;
            out.push((s, w, v));
        }
        out.sort_by(|a, b| (&a.0, a.1).cmp(&(&b.0, b.1)));
        Ok(out)
    }

    /// An own version at `wseq` on `s`, authenticated by the caller (L8): at or above the
    /// stream's next position, the stream moves above it (`R ≥ wseq + 64` and `last`
    /// written, synced by the next `reserve`), and the `R` written before is returned for
    /// the `RolledBack` alert; below it, nothing changes.
    pub fn seen(&self, s: &StreamKey, wseq: u64, name: &Name) -> Result<Option<u64>, Refused> {
        let mut st = self.st.lock();
        let mut ops = Vec::new();
        let stream = self.stream(&mut st, s)?;
        if wseq < stream.next {
            return Ok(None);
        }
        let reserved = stream.r_written;
        stream.r_written = reserved.max(wseq.saturating_add(RESERVE_STEP));
        if wseq > stream.last.wseq {
            stream.last = Last {
                wseq,
                name: Some(name.clone()),
            };
        }
        stream.next = wseq + 1;
        ops.extend(stream_ops(s, stream.r_written, &stream.last));
        let upto = stream.last.wseq;
        if let Some(r) = self.claim_rec(&mut st, s)? {
            Self::close_upto(r, s, upto, &mut ops);
        }
        self.store.ds().apply(ops);
        Ok(Some(reserved))
    }

    /// Nothing was signed at the positions of `res`, and nothing will be: they stay unused, and
    /// their reservations are open no more.
    pub(crate) fn unused(&self, res: &[Reservation]) -> Result<(), Refused> {
        let mut st = self.st.lock();
        let mut ops = Vec::new();
        for r in res {
            if let Some(rec) = self.claim_rec(&mut st, &r.claim.stream)? {
                rec.open.retain(|(first, _)| *first != r.first);
            }
            let at = rec_key("open", &r.claim.stream, Some(r.first));
            ops.push(StoreOp::Remove(at));
        }
        self.store.ds().apply(ops);
        Ok(())
    }

    async fn release_inner(&self, c: &Claim) -> Result<(), Refused> {
        let _v = self.verbs.lock().await;
        self.check_failed()?;
        {
            let mut st = self.st.lock();
            self.check(&mut st, c)?;
            let mut ops = Vec::new();
            if let Some(r) = self.claim_rec(&mut st, &c.stream)? {
                Self::lapse(r, &c.stream, &mut ops);
            }
            self.store.ds().apply(ops);
        }
        self.sync().await
    }

    /// Lapse every claim of `instance` (synced); its later verbs are `FixLocal` 32.
    pub async fn revoke_instance(&self, instance: [u8; 16]) -> Result<(), Refused> {
        let _v = self.verbs.lock().await;
        self.check_failed()?;
        {
            let mut st = self.st.lock();
            let mut ops = Vec::new();
            for (s, r) in st.claims.iter_mut() {
                if r.live && r.instance == instance {
                    Self::lapse(r, s, &mut ops);
                }
            }
            if ops.is_empty() {
                return Ok(());
            }
            self.store.ds().apply(ops);
        }
        self.sync().await
    }

    /// Make every write durable, then record a clean close. Refused after a failed sync.
    pub async fn close(&self) -> Result<(), Refused> {
        let _v = self.verbs.lock().await;
        self.check_failed()?;
        self.sync().await?;
        self.store
            .ds()
            .insert(clean_key(), Bytes::from_static(&[1]));
        self.sync().await?;
        self.clean_on_disk.store(true, Ordering::SeqCst);
        Ok(())
    }
}

impl StreamLedger for LocalLedger {
    fn claim<'a>(
        &'a self,
        key_digest: [u8; 32],
        pid: &'a Name,
        instance: [u8; 16],
    ) -> BoxFuture<'a, Result<Claim, Refused>> {
        Box::pin(self.claim_inner(key_digest, pid, instance))
    }

    fn reserve<'a>(&'a self, c: &'a Claim, n: u8) -> BoxFuture<'a, Result<Reservation, Refused>> {
        Box::pin(self.reserve_inner(c, n))
    }

    fn signed<'a>(
        &'a self,
        c: &'a Claim,
        batch: Vec<Signed>,
    ) -> BoxFuture<'a, Result<(), Refused>> {
        Box::pin(async move {
            let _v = self.verbs.lock().await;
            let ops = self.signed_ops(&[(c.clone(), batch)])?;
            if !ops.is_empty() {
                self.store.ds().apply(ops);
            }
            Ok(())
        })
    }

    fn release<'a>(&'a self, c: &'a Claim) -> BoxFuture<'a, Result<(), Refused>> {
        Box::pin(self.release_inner(c))
    }
}

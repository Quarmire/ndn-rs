//! Suspect marks and the first-verified record (`docs/specs/trust-context.md`,
//! "Suspect marks and the first-verified record").
//!
//! An owner who lost a device marks its key suspected from a time on
//! ([`SuspectMarks::suspect`]). From then on the validator the marks are
//! attached to ([`Validator::attach_suspect_marks`](crate::Validator::attach_suspect_marks))
//! refuses the key's packets, but for Data this device verified (by a walk
//! to an anchor) before the mark: what each watched signer's packets were,
//! first verified here, is recorded ([`FirstVerified`]), and
//! [`SuspectMarks::cut_candidates`] lists it for the owner's revocation cut.
//!
//! Marks and records are local: kept through a [`SuspectStore`], never on
//! the wire. The order of events on this device (`seq`) decides whether a
//! packet was first verified before the mark; the clock only narrows it.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use ndn_packet::{Data, Name};
use ndn_refusal::{NextStep, Reason, Refused};

use crate::TrustError;
use crate::cert_name::{is_cert_name, is_key_name, key_name_of};

/// A packet as this device first verified it, signed by a watched key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstVerified {
    /// The Data name (without the implicit digest).
    pub name: Name,
    /// The packet's implicit SHA-256 digest.
    pub implicit_digest: [u8; 32],
    /// SHA-256 of the packet's signed region.
    pub signed_digest: [u8; 32],
    /// [`public_key_digest`](crate::public_key_digest) of the key that verified it.
    pub key_digest: [u8; 32],
    /// Local time (ms since the Unix epoch) of the first verification.
    pub at_ms: u64,
    /// Order of the event on this device, shared with the marks.
    pub seq: u64,
}

/// A key marked suspected since `since_ms`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MarkEntry {
    /// The key name.
    pub key: Name,
    /// Local time from which the key is suspected (ms since the Unix epoch).
    pub since_ms: u64,
    /// Order of the mark on this device.
    pub seq: u64,
    /// Public-key digests of the key: a signer whose public key is one of
    /// these is the marked key, whatever it is named.
    pub public_keys: Vec<[u8; 32]>,
}

/// What a [`SuspectStore`] holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stored {
    pub marks: Vec<MarkEntry>,
    /// Records, each with its signer's key name.
    pub records: Vec<(Name, FirstVerified)>,
}

/// Where the marks and records are kept.
pub trait SuspectStore: Send + Sync {
    /// Everything kept. Refuses only for unreadable marks: an unreadable
    /// record is dropped (it can only make a later packet refused).
    fn load(&self) -> Result<Stored, Refused>;
    /// Replace the whole set of marks; durable before `Ok`.
    fn put_marks(&self, marks: &[MarkEntry]) -> Result<(), Refused>;
    /// Append one record; may be buffered until [`sync_records`](Self::sync_records).
    fn put_record(&self, key: &Name, rec: &FirstVerified) -> Result<(), Refused>;
    /// Make every record put so far durable.
    fn sync_records(&self) -> Result<(), Refused>;
}

/// The bound of [`SuspectMarks::cut_candidates`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecordBound {
    /// Records first verified before this local time (ms); `None`: before
    /// the key's mark.
    pub held_before_ms: Option<u64>,
}

/// A packet the owner may re-admit by full name in a revocation cut.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    /// Name plus implicit digest.
    pub full_name: Name,
    pub signed_digest: [u8; 32],
    pub key_digest: [u8; 32],
}

/// A refusal of `class` number `n`, with `why`.
pub(crate) fn refusal(class: NextStep, n: u8, why: String) -> Refused {
    Refused {
        reason: Reason::new(class, n),
        why,
        retry_after_ms: None,
    }
}

/// `FixLocal` 3: the suspect store failed.
pub(crate) fn store_failed(why: String) -> Refused {
    refusal(NextStep::FixLocal, 3, why)
}

/// Bounds on what the marks keep.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Caps {
    pub per_key: usize,
    pub keys: usize,
    pub total: usize,
    pub marks: usize,
}

impl Caps {
    pub(crate) const DEFAULT: Caps = Caps {
        per_key: SuspectMarks::RECORDS_PER_KEY,
        keys: SuspectMarks::RECORD_KEYS_MAX,
        total: SuspectMarks::RECORDS_MAX,
        marks: SuspectMarks::MARKS_MAX,
    };
}

/// One key's records, by `(name, signed digest)`.
type Records = HashMap<(Name, [u8; 32]), FirstVerified>;

#[derive(Default)]
struct State {
    marks: BTreeMap<Name, MarkEntry>,
    /// Marked key by each public-key digest its mark lists.
    by_digest: HashMap<[u8; 32], Name>,
    records: HashMap<Name, Records>,
    total: usize,
    next_seq: u64,
}

impl State {
    fn take_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        seq
    }

    fn reindex(&mut self) {
        self.by_digest = self
            .marks
            .values()
            .flat_map(|m| m.public_keys.iter().map(|d| (*d, m.key.clone())))
            .collect();
    }

    /// The mark `key` (or its public key `digest`) is under.
    fn mark_of(&self, key: &Name, digest: Option<&[u8; 32]>) -> Option<&MarkEntry> {
        if self.marks.is_empty() {
            return None;
        }
        self.marks.get(key).or_else(|| {
            digest
                .and_then(|d| self.by_digest.get(d))
                .and_then(|k| self.marks.get(k))
        })
    }

    /// Insert `rec` of `key` unless held or a cap is hit; whether a cap was hit.
    fn insert(&mut self, key: &Name, rec: FirstVerified, caps: &Caps) -> Result<bool, ()> {
        let id = (rec.name.clone(), rec.signed_digest);
        let new_key = !self.records.contains_key(key);
        if self.total >= caps.total || (new_key && self.records.len() >= caps.keys) {
            return Err(());
        }
        let recs = self.records.entry(key.clone()).or_default();
        if recs.contains_key(&id) {
            return Ok(false);
        }
        if recs.len() >= caps.per_key {
            return Err(());
        }
        recs.insert(id, rec);
        self.total += 1;
        Ok(true)
    }
}

/// The signer of a verified packet, as the gate judges it.
pub(crate) struct Signer<'a> {
    /// The key name of the certificate or anchor that verified it.
    pub key: &'a Name,
    /// Its public-key digest.
    pub digest: Option<&'a [u8; 32]>,
}

/// What the gate judges.
pub(crate) enum Gated<'a> {
    /// A `Valid` Data result. `revoked`: the context judging its name
    /// revokes the signer (the mark is skipped). `record`: the walk reached
    /// an anchor, so a record may be made.
    Data {
        data: &'a Data,
        revoked: bool,
        record: bool,
    },
    /// A `Valid` signed-Interest result: no record excuses it.
    Interest,
}

/// [`TrustError::Suspected`] `why` for the packet's signer.
const SIGNER_WHY: &str = "signed it, and it was not first verified on this device before the mark";
/// [`TrustError::Suspected`] `why` for an issuer on the chain.
const ISSUER_WHY: &str = "certified a key on its certificate chain";
/// [`TrustError::Suspected`] `why` for a signed Interest's signer.
const INTEREST_WHY: &str = "signed this Interest";

/// The suspect marks and the first-verified record beside a validator.
pub struct SuspectMarks {
    store: Arc<dyn SuspectStore>,
    watched: Vec<Name>,
    clock: fn() -> u64,
    caps: Caps,
    state: Mutex<State>,
    epoch: AtomicU64,
    full: AtomicBool,
}

impl std::fmt::Debug for SuspectMarks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SuspectMarks")
            .field("watched", &self.watched)
            .field("suspects", &self.suspects())
            .finish_non_exhaustive()
    }
}

impl SuspectMarks {
    /// Records kept per key; past it, nothing new of the key is recorded
    /// (the oldest are kept).
    pub const RECORDS_PER_KEY: usize = 65_536;
    /// Keys with records.
    pub const RECORD_KEYS_MAX: usize = 256;
    /// Records in all.
    pub const RECORDS_MAX: usize = 1 << 20;
    /// Keys marked at once.
    pub const MARKS_MAX: usize = 1_024;

    /// Load the marks and records from `store`. Packets of keys under a
    /// `watched` prefix are recorded; `clock` is local time in ms since the
    /// Unix epoch ([`Self::wall_clock_ms`] outside tests).
    pub fn open(
        store: Arc<dyn SuspectStore>,
        watched: Vec<Name>,
        clock: fn() -> u64,
    ) -> Result<Arc<Self>, Refused> {
        Self::open_with_caps(store, watched, clock, Caps::DEFAULT)
    }

    pub(crate) fn open_with_caps(
        store: Arc<dyn SuspectStore>,
        watched: Vec<Name>,
        clock: fn() -> u64,
        caps: Caps,
    ) -> Result<Arc<Self>, Refused> {
        let stored = store.load()?;
        let mut state = State::default();
        let mut last = 0u64;
        for mark in stored.marks {
            last = last.max(mark.seq);
            state.marks.insert(mark.key.clone(), mark);
        }
        state.reindex();
        let mut full = false;
        for (key, rec) in stored.records {
            last = last.max(rec.seq);
            full |= state.insert(&key, rec, &caps).is_err();
        }
        state.next_seq = last + 1;
        Ok(Arc::new(Self {
            store,
            watched,
            clock,
            caps,
            state: Mutex::new(state),
            epoch: AtomicU64::new(0),
            full: AtomicBool::new(full),
        }))
    }

    /// The system clock, in ms since the Unix epoch.
    pub fn wall_clock_ms() -> u64 {
        use web_time::{SystemTime, UNIX_EPOCH};
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Mark `key` (a key or certificate name) suspected since `since_ms`,
    /// with its public-key digests `public_keys`; a key already marked gets
    /// the new `since` and a new place in the order of events. Records are
    /// made durable first. A store failure leaves the mark in force for
    /// this run (`FixLocal` 3).
    pub fn suspect(
        &self,
        key: &Name,
        since_ms: u64,
        public_keys: Vec<[u8; 32]>,
    ) -> Result<(), Refused> {
        if !is_key_name(key) && !is_cert_name(key) {
            return Err(refusal(
                NextStep::FixRequest,
                3,
                format!(
                    "{key} is not a key name (`<identity>/KEY/<id>`) or a certificate name: \
                     name the lost device's key"
                ),
            ));
        }
        let now = (self.clock)();
        if since_ms > now {
            return Err(refusal(
                NextStep::FixRequest,
                6,
                format!(
                    "the suspect time {since_ms} ms is after this device's clock ({now} ms): \
                     give when the device was lost, not a time to come"
                ),
            ));
        }
        let key = key_name_of(key);
        let mut state = self.lock();
        if !state.marks.contains_key(&key) && state.marks.len() >= self.caps.marks {
            return Err(refusal(
                NextStep::FixRequest,
                4,
                format!(
                    "{} keys are already marked suspected, the most this device keeps: revoke \
                     or unsuspect one of them first",
                    state.marks.len()
                ),
            ));
        }
        let synced = self.store.sync_records();
        let seq = state.take_seq();
        let mut public_keys = public_keys;
        public_keys.sort_unstable();
        public_keys.dedup();
        state.marks.insert(
            key.clone(),
            MarkEntry {
                key: key.clone(),
                since_ms,
                seq,
                public_keys,
            },
        );
        state.reindex();
        self.epoch.fetch_add(1, Ordering::SeqCst);
        let marks: Vec<MarkEntry> = state.marks.values().cloned().collect();
        synced
            .and_then(|()| self.store.put_marks(&marks))
            .map_err(|e| {
                store_failed(format!(
                    "{key} is marked suspected for this run only: the suspect store failed \
                     ({e}); repair the store and mark it again"
                ))
            })
    }

    /// Lift the mark of `key`; whether it was marked. A store failure
    /// leaves it lifted for this run (`FixLocal` 3).
    pub fn unsuspect(&self, key: &Name) -> Result<bool, Refused> {
        let key = key_name_of(key);
        let mut state = self.lock();
        if state.marks.remove(&key).is_none() {
            return Ok(false);
        }
        state.reindex();
        self.epoch.fetch_add(1, Ordering::SeqCst);
        let marks: Vec<MarkEntry> = state.marks.values().cloned().collect();
        self.store.put_marks(&marks).map(|()| true).map_err(|e| {
            store_failed(format!(
                "{key} is unsuspected for this run only: the suspect store failed ({e}); repair \
                 the store and unsuspect it again"
            ))
        })
    }

    /// Since when `key` is suspected, if it is.
    pub fn suspected(&self, key: &Name) -> Option<u64> {
        self.lock().marks.get(&key_name_of(key)).map(|m| m.since_ms)
    }

    /// Every marked key with its `since`, sorted by key.
    pub fn suspects(&self) -> Vec<(Name, u64)> {
        self.lock()
            .marks
            .values()
            .map(|m| (m.key.clone(), m.since_ms))
            .collect()
    }

    /// Whether a cap stopped a record (logged once).
    pub fn record_full(&self) -> bool {
        self.full.load(Ordering::Relaxed)
    }

    /// Moves on every mark and lift.
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::SeqCst)
    }

    /// The records of `key` under `bound` (and, when it is marked, before
    /// its mark), by full name: what a revocation cut may re-admit.
    pub fn cut_candidates(
        &self,
        key: &Name,
        bound: RecordBound,
    ) -> Result<Vec<Candidate>, Refused> {
        let key = key_name_of(key);
        let state = self.lock();
        let mark = state.marks.get(&key);
        let before_ms = match (bound.held_before_ms, mark) {
            (Some(ms), _) => ms,
            (None, Some(m)) => m.since_ms,
            (None, None) => {
                return Err(refusal(
                    NextStep::FixRequest,
                    2,
                    format!(
                        "{key} is not marked suspected and no time bound was given: give the \
                         time the device was lost"
                    ),
                ));
            }
        };
        let before_seq = mark.map_or(u64::MAX, |m| m.seq);
        let mut out: Vec<Candidate> = state
            .records
            .get(&key)
            .into_iter()
            .flat_map(|recs| recs.values())
            .filter(|r| r.at_ms < before_ms && r.seq < before_seq)
            .map(|r| Candidate {
                full_name: r.name.clone().append_implicit_digest(r.implicit_digest),
                signed_digest: r.signed_digest,
                key_digest: r.key_digest,
            })
            .collect();
        let digests: HashSet<[u8; 32]> = out.iter().map(|c| c.key_digest).collect();
        if digests.len() > 1 {
            return Err(refusal(
                NextStep::FixRequest,
                7,
                format!(
                    "{key} verified packets under {} different public keys: a cut names one; \
                     revoke each certificate of the key separately",
                    digests.len()
                ),
            ));
        }
        out.sort_by(|a, b| a.full_name.cmp(&b.full_name));
        Ok(out)
    }

    fn watches(&self, key: &Name) -> bool {
        self.watched.iter().any(|p| key.has_prefix(p))
    }

    /// The gate: the refusal of a verified packet whose `issuers` (keys
    /// above the signer on its chain, each with its public-key digest) or
    /// `signer` is marked; for Data of an unmarked watched signer whose walk
    /// reached an anchor, the record. One lock covers both.
    pub(crate) fn gate(
        &self,
        signer: Signer<'_>,
        issuers: &[(Name, Option<[u8; 32]>)],
        packet: Gated<'_>,
    ) -> Result<(), TrustError> {
        let suspected = |m: &MarkEntry, why| TrustError::Suspected {
            key: m.key.to_string(),
            since_ms: m.since_ms,
            why,
        };
        let mut state = self.lock();
        for (name, digest) in issuers {
            if let Some(m) = state.mark_of(name, digest.as_ref()) {
                return Err(suspected(m, ISSUER_WHY));
            }
        }
        let mark = state.mark_of(signer.key, signer.digest).cloned();
        let (data, revoked, record) = match packet {
            Gated::Interest => {
                return mark.map_or(Ok(()), |m| Err(suspected(&m, INTEREST_WHY)));
            }
            Gated::Data {
                data,
                revoked,
                record,
            } => (data, revoked, record),
        };
        let signed = crate::signed_region_digest(data);
        if let Some(m) = mark {
            if revoked {
                return Ok(());
            }
            let held = state
                .records
                .get(signer.key)
                .and_then(|recs| recs.get(&(data.name.as_ref().clone(), signed)))
                .is_some_and(|r| {
                    Some(&r.key_digest) == signer.digest && r.seq < m.seq && r.at_ms < m.since_ms
                });
            return if held {
                Ok(())
            } else {
                Err(suspected(&m, SIGNER_WHY))
            };
        }
        let Some(digest) = signer.digest else {
            return Ok(());
        };
        if !record || !self.watches(signer.key) {
            return Ok(());
        }
        let rec = FirstVerified {
            name: data.name.as_ref().clone(),
            implicit_digest: data.implicit_digest(),
            signed_digest: signed,
            key_digest: *digest,
            at_ms: (self.clock)(),
            seq: state.next_seq,
        };
        match state.insert(signer.key, rec.clone(), &self.caps) {
            Ok(true) => {
                state.next_seq += 1;
                if let Err(e) = self.store.put_record(signer.key, &rec) {
                    tracing::warn!(key = %signer.key, name = %rec.name, error = %e,
                        "first-verified record kept for this run only: the suspect store failed");
                }
            }
            Ok(false) => {}
            Err(()) => {
                if !self.full.swap(true, Ordering::Relaxed) {
                    tracing::warn!(key = %signer.key,
                        "first-verified record full: nothing new is recorded (the oldest are kept)");
                }
            }
        }
        Ok(())
    }
}

/// An in-memory [`SuspectStore`] (tests, wasm hosts) with a fail switch.
#[derive(Debug, Default)]
pub struct MemorySuspectStore {
    stored: Mutex<Stored>,
    failing: AtomicBool,
}

impl MemorySuspectStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// A store holding `stored`.
    pub fn with(stored: Stored) -> Self {
        Self {
            stored: Mutex::new(stored),
            failing: AtomicBool::new(false),
        }
    }

    /// Make every write (and `load`) fail while `failing`.
    pub fn set_failing(&self, failing: bool) {
        self.failing.store(failing, Ordering::SeqCst);
    }

    /// What the store holds now.
    pub fn stored(&self) -> Stored {
        self.stored
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn check(&self) -> Result<(), Refused> {
        if self.failing.load(Ordering::SeqCst) {
            Err(store_failed(
                "the in-memory suspect store is switched to fail".to_string(),
            ))
        } else {
            Ok(())
        }
    }

    fn guard(&self) -> MutexGuard<'_, Stored> {
        self.stored.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl SuspectStore for MemorySuspectStore {
    fn load(&self) -> Result<Stored, Refused> {
        self.check()?;
        Ok(self.stored())
    }

    fn put_marks(&self, marks: &[MarkEntry]) -> Result<(), Refused> {
        self.check()?;
        self.guard().marks = marks.to_vec();
        Ok(())
    }

    fn put_record(&self, key: &Name, rec: &FirstVerified) -> Result<(), Refused> {
        self.check()?;
        self.guard().records.push((key.clone(), rec.clone()));
        Ok(())
    }

    fn sync_records(&self) -> Result<(), Refused> {
        self.check()
    }
}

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

use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};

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
    /// Remove these records, each with its signer's key name; may be buffered. One that comes
    /// back after a crash does no harm.
    fn remove_records(&self, gone: &[(Name, FirstVerified)]) -> Result<(), Refused>;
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

/// What [`Validator::record_verified`](crate::Validator::record_verified)
/// did with an authenticated packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recorded {
    /// Recorded now: first verified here.
    New,
    /// Already recorded (same name and signed region).
    Held,
    /// Not recorded: the key's authority records are at
    /// [`SuspectMarks::AUTHORITY_RECORDS_PER_KEY`] (or a byte or key cap);
    /// [`SuspectMarks::authority_full`] tells it from then on.
    Full,
    /// Not recorded: the key is marked suspected; what it signs from now on
    /// is never first verified before the mark.
    Marked,
    /// Not recorded: the key is under no watched prefix.
    Unwatched,
    /// Not recorded: the validator does not walk this name to a trust
    /// anchor (accept-signed), so nothing vouches it was verified.
    Unanchored,
}

/// Bounds on what the marks keep.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Caps {
    pub per_key: usize,
    /// [`SuspectMarks::AUTHORITY_RECORDS_PER_KEY`]; the other caps bound
    /// the authority records apart from the data records, with the same
    /// values.
    pub authority_per_key: usize,
    pub keys: usize,
    pub total: usize,
    pub marks: usize,
    pub per_key_bytes: usize,
    pub total_bytes: usize,
}

impl Caps {
    pub(crate) const DEFAULT: Caps = Caps {
        per_key: SuspectMarks::RECORDS_PER_KEY,
        authority_per_key: SuspectMarks::AUTHORITY_RECORDS_PER_KEY,
        keys: SuspectMarks::RECORD_KEYS_MAX,
        total: SuspectMarks::RECORDS_MAX,
        marks: SuspectMarks::MARKS_MAX,
        per_key_bytes: SuspectMarks::RECORD_BYTES_PER_KEY,
        total_bytes: SuspectMarks::RECORD_BYTES_MAX,
    };
}

/// One key's records, by `(name, signed digest)`, and their size.
#[derive(Default)]
struct KeyRecords {
    recs: HashMap<(Name, [u8; 32]), FirstVerified>,
    bytes: usize,
}

/// Octets a record takes, as stored: its Name TLV and the fixed tail.
pub(crate) fn record_size(name_tlv_len: usize) -> usize {
    name_tlv_len + 3 * 32 + 2 * 8
}

/// The key a store keeps `key`'s authority records under: the key name and
/// a keyword component no key or certificate name carries, so a store
/// keeps them apart from the data records (each under its own caps) and
/// they load back into their own pool.
fn authority_key(key: &Name) -> Name {
    key.clone().append_component(authority_marker())
}

/// The last component of [`authority_key`].
fn authority_marker() -> ndn_packet::NameComponent {
    ndn_packet::NameComponent::keyword(bytes::Bytes::from_static(b"authority-records"))
}

/// A stored record's key: the signer's key name, and whether it is an
/// authority record ([`authority_key`]).
fn stored_key(key: Name) -> (Name, bool) {
    match key.components().split_last() {
        Some((last, rest)) if *last == authority_marker() => {
            (Name::from_components(rest.iter().cloned()), true)
        }
        _ => (key, false),
    }
}

/// One set of records (the data records, or the authority records) under
/// its caps.
#[derive(Default)]
struct Pool {
    records: HashMap<Name, KeyRecords>,
    total: usize,
    bytes: usize,
}

impl Pool {
    /// Whether `(name, signed)` of `key` is held.
    fn holds(&self, key: &Name, id: &(Name, [u8; 32])) -> bool {
        self.records
            .get(key)
            .is_some_and(|r| r.recs.contains_key(id))
    }

    /// Insert `rec` (`size` octets) of `key` unless a cap is hit (`Err`);
    /// `per_key` records at most for one key.
    fn insert(
        &mut self,
        key: &Name,
        rec: FirstVerified,
        size: usize,
        caps: &Caps,
        per_key: usize,
    ) -> Result<(), ()> {
        let held = self.records.get(key);
        let (count, bytes) = held.map_or((0, 0), |r| (r.recs.len(), r.bytes));
        if self.total >= caps.total
            || self.bytes + size > caps.total_bytes
            || (held.is_none() && self.records.len() >= caps.keys)
            || count >= per_key
            || bytes + size > caps.per_key_bytes
        {
            return Err(());
        }
        let recs = self.records.entry(key.clone()).or_default();
        recs.recs.insert((rec.name.clone(), rec.signed_digest), rec);
        recs.bytes += size;
        self.total += 1;
        self.bytes += size;
        Ok(())
    }

    /// Take out the records of `key` that `gone` picks.
    fn take(
        &mut self,
        key: &Name,
        gone: impl Fn(&FirstVerified) -> bool,
        out: &mut Vec<(Name, FirstVerified)>,
    ) {
        let Some(of) = self.records.get_mut(key) else {
            return;
        };
        for (_, rec) in of.recs.extract_if(|_, rec| gone(rec)) {
            let size = record_size(rec.name.encode_to_tlv().len());
            of.bytes -= size;
            self.bytes -= size;
            self.total -= 1;
            out.push((key.clone(), rec));
        }
        if of.recs.is_empty() {
            self.records.remove(key);
        }
    }
}

#[derive(Default)]
struct State {
    marks: BTreeMap<Name, MarkEntry>,
    /// Marked key by each public-key digest its mark lists.
    by_digest: HashMap<[u8; 32], Name>,
    /// Records the gate made of Data.
    data: Pool,
    /// Records [`SuspectMarks::record_authority`] made.
    authority: Pool,
    /// Keys whose authority records hit a cap.
    authority_full: HashSet<Name>,
    next_seq: u64,
}

impl State {
    /// The next place in the order of events; `None` once exhausted (only
    /// a corrupt store gets near `u64::MAX`).
    fn take_seq(&mut self) -> Option<u64> {
        let seq = self.next_seq;
        self.next_seq = seq.checked_add(1)?;
        Some(seq)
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
///
/// Nothing is dropped by itself: who knows which data still matters says so
/// ([`Self::forget_data`]).
pub struct SuspectMarks {
    store: Arc<dyn SuspectStore>,
    watched: RwLock<Vec<Name>>,
    /// Of each key and public key only the first packet is recorded.
    first_only: bool,
    clock: fn() -> u64,
    caps: Caps,
    state: Mutex<State>,
    /// Serializes the store writes of `suspect` and `unsuspect` (in the
    /// order their marks were taken), outside the state lock.
    persist: Mutex<()>,
    /// Read by each gate across a record's insert and append; written by
    /// `suspect` around `sync_records`.
    appends: RwLock<()>,
    /// Whether any key is marked: the gate's lock-free fast path.
    marked_any: AtomicBool,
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
    /// Authority records ([`Validator::record_verified`](crate::Validator::record_verified))
    /// kept per key, apart from [`Self::RECORDS_PER_KEY`]; past it, nothing
    /// new of the key is recorded and [`Self::authority_full`] says so.
    pub const AUTHORITY_RECORDS_PER_KEY: usize = 65_536;
    /// Keys with records.
    pub const RECORD_KEYS_MAX: usize = 256;
    /// Records in all.
    pub const RECORDS_MAX: usize = 1 << 20;
    /// Keys marked at once.
    pub const MARKS_MAX: usize = 1_024;
    /// Record bytes (names and digests, as stored) kept per key.
    pub const RECORD_BYTES_PER_KEY: usize = 16 << 20;
    /// Record bytes kept in all.
    pub const RECORD_BYTES_MAX: usize = 256 << 20;
    /// Public-key digests one mark lists (the marks file's one-octet count).
    pub const MARK_KEYS_MAX: usize = 255;

    /// Load the marks and records from `store`. Packets of keys under a
    /// `watched` prefix are recorded; `clock` is local time in ms since the
    /// Unix epoch ([`Self::wall_clock_ms`] outside tests). A stored `seq` of
    /// `u64::MAX` is corrupt and dropped; records past the caps are not kept.
    pub fn open(
        store: Arc<dyn SuspectStore>,
        watched: Vec<Name>,
        clock: fn() -> u64,
    ) -> Result<Arc<Self>, Refused> {
        Self::open_with_caps(store, watched, clock, Caps::DEFAULT)
    }

    /// For a forwarder that keeps no data of its own: recorded is only the first packet of each
    /// key and public key, which tells since when this device knows it. Little is held then, however
    /// much passes; but once a key is marked, what else it signed before isn't known here and is
    /// refused. Nothing is watched yet ([`Self::watch`]).
    pub fn open_first_seen(
        store: Arc<dyn SuspectStore>,
        clock: fn() -> u64,
    ) -> Result<Arc<Self>, Refused> {
        Self::load(store, Vec::new(), clock, Caps::DEFAULT, true)
    }

    /// Record from now on what keys under `prefix` sign, too.
    pub fn watch(&self, prefix: &Name) {
        let mut watched = (self.watched.write()).unwrap_or_else(PoisonError::into_inner);
        if !watched.iter().any(|p| prefix.has_prefix(p)) {
            watched.push(prefix.clone());
        }
    }

    pub(crate) fn open_with_caps(
        store: Arc<dyn SuspectStore>,
        watched: Vec<Name>,
        clock: fn() -> u64,
        caps: Caps,
    ) -> Result<Arc<Self>, Refused> {
        Self::load(store, watched, clock, caps, false)
    }

    fn load(
        store: Arc<dyn SuspectStore>,
        watched: Vec<Name>,
        clock: fn() -> u64,
        caps: Caps,
        first_only: bool,
    ) -> Result<Arc<Self>, Refused> {
        let stored = store.load()?;
        let mut state = State::default();
        let mut last = None::<u64>;
        for mark in stored.marks {
            if mark.seq == u64::MAX {
                return Err(store_failed(format!(
                    "the suspect marks are corrupt: the mark of {} has the impossible seq \
                     u64::MAX; restore the marks file from a backup, or remove it and mark \
                     the lost devices' keys again",
                    mark.key
                )));
            }
            last = last.max(Some(mark.seq));
            state.marks.insert(mark.key.clone(), mark);
        }
        state.reindex();
        let mut full = false;
        for (key, rec) in stored.records {
            if rec.seq == u64::MAX {
                continue;
            }
            last = last.max(Some(rec.seq));
            let (key, authority) = stored_key(key);
            let (pool, per_key) = if authority {
                (&mut state.authority, caps.authority_per_key)
            } else {
                (&mut state.data, caps.per_key)
            };
            let id = (rec.name.clone(), rec.signed_digest);
            if !pool.holds(&key, &id) {
                let size = record_size(rec.name.encode_to_tlv().len());
                if pool.insert(&key, rec, size, &caps, per_key).is_err() {
                    if authority {
                        state.authority_full.insert(key);
                    } else {
                        full = true;
                    }
                }
            }
        }
        // `last < u64::MAX`, so this never overflows.
        state.next_seq = last.map_or(0, |l| l + 1);
        let marked_any = !state.marks.is_empty();
        Ok(Arc::new(Self {
            store,
            watched: RwLock::new(watched),
            first_only,
            clock,
            caps,
            state: Mutex::new(state),
            persist: Mutex::new(()),
            appends: RwLock::new(()),
            marked_any: AtomicBool::new(marked_any),
            // From 1, so attaching marks moves a validator's trust epoch:
            // what was judged before they were attached is judged again.
            epoch: AtomicU64::new(1),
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

    /// After a change of the marks under `state`: the fast-path flag, the
    /// epoch, and the snapshot to write.
    fn changed(&self, state: &mut State) -> Vec<MarkEntry> {
        state.reindex();
        self.marked_any
            .store(!state.marks.is_empty(), Ordering::SeqCst);
        self.epoch.fetch_add(1, Ordering::SeqCst);
        state.marks.values().cloned().collect()
    }

    /// Mark `key` (a key or certificate name) suspected since `since_ms`,
    /// with its public-key digests `public_keys` (at most
    /// [`Self::MARK_KEYS_MAX`]); a key already marked gets the new `since`,
    /// a new place in the order of events, and keeps the digests its mark
    /// already lists (the union). The mark is in force at
    /// once; then the records are made durable and the marks written, each
    /// tried whatever the other did. A store failure leaves the mark for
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
        let _persist = self.persist.lock().unwrap_or_else(PoisonError::into_inner);
        let marks = {
            let mut state = self.lock();
            if !state.marks.contains_key(&key) && state.marks.len() >= self.caps.marks {
                return Err(refusal(
                    NextStep::FixRequest,
                    4,
                    format!(
                        "{} keys are already marked suspected, the most this device keeps: \
                         revoke or unsuspect one of them first",
                        state.marks.len()
                    ),
                ));
            }
            // A key marked already keeps every digest its mark lists: the union, never
            // replaced by fewer (a restart's certificate cache may no longer hold them).
            let mut public_keys = public_keys;
            if let Some(old) = state.marks.get(&key) {
                public_keys.extend_from_slice(&old.public_keys);
            }
            public_keys.sort_unstable();
            public_keys.dedup();
            if public_keys.len() > Self::MARK_KEYS_MAX {
                return Err(refusal(
                    NextStep::FixRequest,
                    4,
                    format!(
                        "{key} would be marked with {} public keys, more than the {} a mark \
                         keeps: revoke the key's certificates instead",
                        public_keys.len(),
                        Self::MARK_KEYS_MAX
                    ),
                ));
            }
            let Some(seq) = state.take_seq() else {
                return Err(store_failed(format!(
                    "{key} cannot be marked: the suspect store's order of events is exhausted \
                     (a corrupt store); move <pib>/suspect aside and mark it again"
                )));
            };
            state.marks.insert(
                key.clone(),
                MarkEntry {
                    key: key.clone(),
                    since_ms,
                    seq,
                    public_keys,
                },
            );
            self.changed(&mut state)
        };
        // Every record inserted before the mark has been appended once no
        // gate holds the appends guard.
        let synced = {
            let _appends = self.appends.write().unwrap_or_else(PoisonError::into_inner);
            self.store.sync_records()
        };
        let put = self.store.put_marks(&marks);
        match synced.and(put) {
            Ok(()) => Ok(()),
            Err(e) => Err(store_failed(format!(
                "{key} is marked suspected, but the suspect store failed ({e}), so the mark may \
                 hold for this run only; repair the store and mark it again"
            ))),
        }
    }

    /// Lift the mark of `key`; whether it was marked. A store failure
    /// leaves it lifted for this run (`FixLocal` 3).
    pub fn unsuspect(&self, key: &Name) -> Result<bool, Refused> {
        let key = key_name_of(key);
        let _persist = self.persist.lock().unwrap_or_else(PoisonError::into_inner);
        let marks = {
            let mut state = self.lock();
            if state.marks.remove(&key).is_none() {
                return Ok(false);
            }
            self.changed(&mut state)
        };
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

    /// Since when the key with this public-key digest is suspected, if a mark lists the
    /// digest (the durable mark's own digests, not a certificate cache).
    pub fn suspected_digest(&self, digest: &[u8; 32]) -> Option<u64> {
        let st = self.lock();
        let key = st.by_digest.get(digest)?;
        st.marks.get(key).map(|m| m.since_ms)
    }

    /// Every marked key with its `since`, sorted by key.
    pub fn suspects(&self) -> Vec<(Name, u64)> {
        self.lock()
            .marks
            .values()
            .map(|m| (m.key.clone(), m.since_ms))
            .collect()
    }

    /// Whether a cap stopped a data record (logged once), and nothing was dropped since.
    pub fn record_full(&self) -> bool {
        self.full.load(Ordering::Relaxed)
    }

    /// How much of the room for data records is used, in percent: of all of it, or of the key's
    /// that has the most.
    pub fn data_fill(&self) -> usize {
        let state = self.lock();
        let part = |used: usize, of: usize| used.saturating_mul(100) / of.max(1);
        let pool = &state.data;
        let keys = pool.records.values().flat_map(|r| {
            [
                part(r.recs.len(), self.caps.per_key),
                part(r.bytes, self.caps.per_key_bytes),
            ]
        });
        keys.chain([
            part(pool.total, self.caps.total),
            part(pool.bytes, self.caps.total_bytes),
            part(pool.records.len(), self.caps.keys),
        ])
        .max()
        .unwrap_or(0)
    }

    /// The names of the data packets first verified here before `at_ms`.
    pub fn data_before(&self, at_ms: u64) -> HashSet<Name> {
        let state = self.lock();
        let all = state.data.records.values().flat_map(|r| r.recs.values());
        all.filter(|r| r.at_ms < at_ms)
            .map(|r| r.name.clone())
            .collect()
    }

    /// At most `most` records with their signer's key name, data and authority records alike, in
    /// the order in which they were made: those after the `seq` `after`, of `key` (a key or
    /// certificate name; `None`: of every key). To go through all of them, ask again with the last
    /// one's `seq` until none comes; what is recorded meanwhile comes at the end. A packet may come
    /// twice, once as each kind. The order holds over a restart, so a host that never uses
    /// [`Self::forget_data`] can go on where it was. Packets wait to be judged while one answer is
    /// put together.
    pub fn records_after(
        &self,
        key: Option<&Name>,
        after: Option<u64>,
        most: usize,
    ) -> Vec<(Name, FirstVerified)> {
        let key = key.map(key_name_of);
        let state = self.lock();
        // The first so many of them, the last one on top.
        let mut first = BinaryHeap::new();
        let all = [&state.data, &state.authority];
        let of = (all.into_iter().flat_map(|pool| &pool.records))
            .filter(|(of, _)| key.as_ref().is_none_or(|key| key == *of));
        for (of, recs) in of {
            for (id, rec) in &recs.recs {
                if after.is_some_and(|after| rec.seq <= after) {
                    continue;
                }
                if first.len() < most {
                    first.push((rec.seq, of, id));
                } else if let Some(mut last) = first.peek_mut()
                    && rec.seq < last.0
                {
                    *last = (rec.seq, of, id);
                }
            }
        }
        (first.into_sorted_vec().into_iter())
            .filter_map(|(seq, of, id)| {
                let held = |pool: &&Pool| pool.records.get(of)?.recs.get(id).cloned();
                let rec = all.iter().filter_map(held).find(|rec| rec.seq == seq)?;
                Some((of.clone(), rec))
            })
            .collect()
    }

    /// Drop the data records that `gone` picks by the signer's key name and the record, but none
    /// of a marked key. How many. A store failure drops them for this run only (`FixLocal` 3).
    pub fn forget_data(
        &self,
        gone: impl Fn(&Name, &FirstVerified) -> bool,
    ) -> Result<usize, Refused> {
        // No record is between its insert and its append.
        let _appends = self.appends.write().unwrap_or_else(PoisonError::into_inner);
        let mut out = Vec::new();
        {
            let mut state = self.lock();
            let keys: Vec<Name> = state.data.records.keys().cloned().collect();
            for key in keys {
                if state.mark_of(&key, None).is_none() {
                    state.data.take(&key, |rec| gone(&key, rec), &mut out);
                }
            }
        }
        if out.is_empty() {
            return Ok(0);
        }
        self.full.store(false, Ordering::Relaxed);
        self.store.remove_records(&out).map(|()| out.len())
    }

    /// Whether a cap stopped an authority record of `key` (a key or
    /// certificate name): [`Self::AUTHORITY_RECORDS_PER_KEY`], or a byte or
    /// key cap. From then on its record is incomplete.
    pub fn authority_full(&self, key: &Name) -> bool {
        self.lock().authority_full.contains(&key_name_of(key))
    }

    /// Moves on every mark and lift; starts at 1.
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::SeqCst)
    }

    /// The records of `key` under `bound` (and, when it is marked, before
    /// its mark), data and authority records alike, by full name: what a
    /// revocation cut may re-admit.
    pub fn cut_candidates(
        &self,
        key: &Name,
        bound: RecordBound,
    ) -> Result<Vec<Candidate>, Refused> {
        let out = self.candidates(key, bound)?;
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
        Ok(out)
    }

    /// As [`Self::cut_candidates`], of the one public key with SHA-256
    /// `key_digest`: another under the same key name doesn't refuse it.
    pub fn cut_candidates_of(
        &self,
        key: &Name,
        key_digest: &[u8; 32],
        bound: RecordBound,
    ) -> Result<Vec<Candidate>, Refused> {
        let mut out = self.candidates(key, bound)?;
        out.retain(|c| c.key_digest == *key_digest);
        Ok(out)
    }

    fn candidates(&self, key: &Name, bound: RecordBound) -> Result<Vec<Candidate>, Refused> {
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
        let mut out: Vec<Candidate> = [&state.data, &state.authority]
            .into_iter()
            .filter_map(|pool| pool.records.get(&key))
            .flat_map(|recs| recs.recs.values())
            .filter(|r| r.at_ms < before_ms && r.seq < before_seq)
            .map(|r| Candidate {
                full_name: r.name.clone().append_implicit_digest(r.implicit_digest),
                signed_digest: r.signed_digest,
                key_digest: r.key_digest,
            })
            .collect();
        out.sort_by(|a, b| a.full_name.cmp(&b.full_name));
        out.dedup();
        Ok(out)
    }

    fn watches(&self, key: &Name) -> bool {
        let watched = (self.watched.read()).unwrap_or_else(PoisonError::into_inner);
        watched.iter().any(|p| key.has_prefix(p))
    }

    /// Whether a packet of this key is due to be recorded.
    fn due(&self, key: &Name, digest: &[u8; 32]) -> bool {
        if !self.watches(key) {
            return false;
        }
        let known = |r: &KeyRecords| r.recs.values().any(|r| r.key_digest == *digest);
        !self.first_only || !(self.lock().data.records.get(key)).is_some_and(known)
    }

    /// Whether any of `keys` (key names with public-key digests) is marked.
    /// Lock-free while nothing is.
    pub(crate) fn any_marked(&self, keys: &[(Name, Option<[u8; 32]>)]) -> bool {
        if !self.marked_any.load(Ordering::SeqCst) {
            return false;
        }
        let state = self.lock();
        keys.iter()
            .any(|(name, digest)| state.mark_of(name, digest.as_ref()).is_some())
    }

    /// The gate: the refusal of a verified packet whose `issuers` (keys
    /// above the signer on its chain, each with its public-key digest) or
    /// `signer` is marked; for Data of an unmarked watched signer whose walk
    /// reached an anchor, the record. The mark check and the record's
    /// insert share one lock; the hashing and the store append are outside
    /// it, and nothing is locked while no key is marked and no record is due.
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
        let marked_any = self.marked_any.load(Ordering::SeqCst);
        let (data, revoked, record) = match packet {
            Gated::Interest => {
                if !marked_any {
                    return Ok(());
                }
                let state = self.lock();
                for (name, digest) in issuers {
                    if let Some(m) = state.mark_of(name, digest.as_ref()) {
                        return Err(suspected(m, ISSUER_WHY));
                    }
                }
                return state
                    .mark_of(signer.key, signer.digest)
                    .map_or(Ok(()), |m| Err(suspected(m, INTEREST_WHY)));
            }
            Gated::Data {
                data,
                revoked,
                record,
            } => (data, revoked, record),
        };
        // No cut asks for what a key signed that is revoked already.
        let recordable = match signer.digest {
            Some(d) if record && !revoked && self.due(signer.key, d) => Some(*d),
            _ => None,
        };
        if !marked_any && recordable.is_none() {
            return Ok(());
        }
        let signed = crate::signed_region_digest(data);
        // The record's name is copied out of the packet's buffer: a slice
        // of it would keep the whole received packet alive.
        let copied = recordable.map(|_| {
            let tlv = data.name.encode_to_tlv();
            let name = Name::decode_from_tlv(bytes::Bytes::copy_from_slice(&tlv))
                .unwrap_or_else(|_| data.name.as_ref().clone());
            (name, record_size(tlv.len()))
        });
        let at_ms = (self.clock)();
        let id = (data.name.as_ref().clone(), signed);
        // Held across the insert and the store append: `suspect` takes it
        // exclusively before syncing, so every record ordered before a mark
        // is in the store when the records are made durable.
        let _appends = self.appends.read().unwrap_or_else(PoisonError::into_inner);
        let made = {
            let mut state = self.lock();
            for (name, digest) in issuers {
                if let Some(m) = state.mark_of(name, digest.as_ref()) {
                    return Err(suspected(m, ISSUER_WHY));
                }
            }
            if let Some(m) = state.mark_of(signer.key, signer.digest) {
                if revoked {
                    return Ok(());
                }
                let held = [&state.data, &state.authority]
                    .into_iter()
                    .filter_map(|pool| pool.records.get(signer.key))
                    .filter_map(|recs| recs.recs.get(&id))
                    .any(|r| {
                        Some(&r.key_digest) == signer.digest
                            && r.seq < m.seq
                            && r.at_ms < m.since_ms
                    });
                return if held {
                    Ok(())
                } else {
                    Err(suspected(m, SIGNER_WHY))
                };
            }
            let (Some(key_digest), Some((name, size))) = (recordable, copied) else {
                return Ok(());
            };
            if state.data.holds(signer.key, &id) {
                return Ok(());
            }
            let seq = state.next_seq;
            let rec = FirstVerified {
                name,
                implicit_digest: data.implicit_digest(),
                signed_digest: signed,
                key_digest,
                at_ms,
                seq,
            };
            let fits = seq < u64::MAX
                && state
                    .data
                    .insert(signer.key, rec.clone(), size, &self.caps, self.caps.per_key)
                    .is_ok();
            if fits {
                state.next_seq = seq + 1;
            }
            fits.then_some(rec)
        };
        match made {
            Some(rec) => {
                // Outside the state lock, under the appends guard; the
                // store keeps them in seq order on load.
                if let Err(e) = self.store.put_record(signer.key, &rec) {
                    tracing::warn!(key = %signer.key, name = %rec.name, error = %e,
                        "first-verified record kept for this run only: the suspect store failed");
                }
            }
            None => {
                if !self.full.swap(true, Ordering::Relaxed) {
                    tracing::warn!(key = %signer.key,
                        "first-verified record full: nothing new is recorded (the oldest are kept)");
                }
            }
        }
        Ok(())
    }

    /// Record `data`, authenticated with the key `key` whose public-key
    /// digest is `key_digest`, as first verified now among the key's authority
    /// records, under their own caps
    /// ([`Self::AUTHORITY_RECORDS_PER_KEY`]): [`Validator::record_verified`](crate::Validator::record_verified).
    /// Nothing for a key under no watched prefix, or marked. The record is
    /// in the store (to be made durable with the others before a mark)
    /// before `Ok(Recorded::New)`; a store failure keeps it for this run
    /// only (`FixLocal` 3).
    pub(crate) fn record_authority(
        &self,
        key: &Name,
        key_digest: [u8; 32],
        data: &Data,
    ) -> Result<Recorded, Refused> {
        if !self.watches(key) {
            return Ok(Recorded::Unwatched);
        }
        let signed = crate::signed_region_digest(data);
        // Copied out of the packet's buffer, as the gate's records are.
        let tlv = data.name.encode_to_tlv();
        let name = Name::decode_from_tlv(bytes::Bytes::copy_from_slice(&tlv))
            .unwrap_or_else(|_| data.name.as_ref().clone());
        let size = record_size(tlv.len());
        let at_ms = (self.clock)();
        let id = (data.name.as_ref().clone(), signed);
        // As in the gate: `suspect` syncs the records only once no record
        // is between its insert and its append.
        let _appends = self.appends.read().unwrap_or_else(PoisonError::into_inner);
        let rec = {
            let mut state = self.lock();
            if state.mark_of(key, Some(&key_digest)).is_some() {
                return Ok(Recorded::Marked);
            }
            if state.authority.holds(key, &id) {
                return Ok(Recorded::Held);
            }
            let seq = state.next_seq;
            if seq == u64::MAX {
                return Err(store_failed(format!(
                    "{} cannot be recorded: the suspect store's order of events is exhausted \
                     (a corrupt store); move <pib>/suspect aside",
                    data.name
                )));
            }
            let rec = FirstVerified {
                name,
                implicit_digest: data.implicit_digest(),
                signed_digest: signed,
                key_digest,
                at_ms,
                seq,
            };
            let per_key = self.caps.authority_per_key;
            if state
                .authority
                .insert(key, rec.clone(), size, &self.caps, per_key)
                .is_err()
            {
                if state.authority_full.insert(key.clone()) {
                    tracing::warn!(key = %key,
                        "authority records full for this key: nothing new of it is recorded");
                }
                return Ok(Recorded::Full);
            }
            state.next_seq = seq + 1;
            rec
        };
        self.store
            .put_record(&authority_key(key), &rec)
            .map(|()| Recorded::New)
            .map_err(|e| {
                store_failed(format!(
                    "{} of {key} is recorded as first verified for this run only: the suspect \
                     store failed ({e}); repair the store",
                    rec.name
                ))
            })
    }
}

/// An in-memory [`SuspectStore`] (tests, wasm hosts) with fail switches,
/// for every operation or one at a time.
#[derive(Debug, Default)]
pub struct MemorySuspectStore {
    stored: Mutex<Stored>,
    failing: AtomicBool,
    put_marks_failing: AtomicBool,
    sync_failing: AtomicBool,
}

impl MemorySuspectStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// A store holding `stored`.
    pub fn with(stored: Stored) -> Self {
        Self {
            stored: Mutex::new(stored),
            ..Self::default()
        }
    }

    /// Make every operation fail while `failing`.
    pub fn set_failing(&self, failing: bool) {
        self.failing.store(failing, Ordering::SeqCst);
    }

    /// Make `put_marks` alone fail while `failing`.
    pub fn set_put_marks_failing(&self, failing: bool) {
        self.put_marks_failing.store(failing, Ordering::SeqCst);
    }

    /// Make `sync_records` alone fail while `failing`.
    pub fn set_sync_failing(&self, failing: bool) {
        self.sync_failing.store(failing, Ordering::SeqCst);
    }

    /// What the store holds now.
    pub fn stored(&self) -> Stored {
        self.guard().clone()
    }

    fn check(&self, op: Option<&AtomicBool>) -> Result<(), Refused> {
        if self.failing.load(Ordering::SeqCst) || op.is_some_and(|f| f.load(Ordering::SeqCst)) {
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
        self.check(None)?;
        Ok(self.stored())
    }

    fn put_marks(&self, marks: &[MarkEntry]) -> Result<(), Refused> {
        self.check(Some(&self.put_marks_failing))?;
        self.guard().marks = marks.to_vec();
        Ok(())
    }

    fn put_record(&self, key: &Name, rec: &FirstVerified) -> Result<(), Refused> {
        self.check(None)?;
        self.guard().records.push((key.clone(), rec.clone()));
        Ok(())
    }

    fn sync_records(&self) -> Result<(), Refused> {
        self.check(Some(&self.sync_failing))
    }

    fn remove_records(&self, gone: &[(Name, FirstVerified)]) -> Result<(), Refused> {
        self.check(None)?;
        let gone: HashSet<u64> = gone.iter().map(|(_, r)| r.seq).collect();
        self.guard().records.retain(|(_, r)| !gone.contains(&r.seq));
        Ok(())
    }
}

//! Test kit of the network half: a [`Host`] whose log is a toy (held seqs and
//! declared voids per device), and a [`Wire`] that answers the Interests the
//! half sends from a script and counts them, and carries the Interests a case
//! injects to the half's own server.
//!
//! The toy log decides nothing the real one does: an entry's Content is its
//! verdict. `g…` is genuine; `f…` fails its signature; `v` + 8 octets is
//! genuine and says its writer had nothing between that seq and its own (a
//! gap statement). What the cases check is what the network half asks for,
//! of whom, and how often, and what it hands the node.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use ndn_app::{AppError, Connection};
use ndn_foundation_types::Name;
use ndn_packet::encode::DataBuilder;
use ndn_packet::lp::encode_lp_nack;
use ndn_packet::{Data, Interest, NackReason};
use ndn_sync::StoreOp;
use parking_lot::Mutex;
use tokio::sync::mpsc;

use crate::error::{Refusal, Timestamp};
use crate::log::{Blob, Outcome, Want};
use crate::register::EntryId;
use crate::seal::GrantRefusal;
use crate::sync::Taken;
use crate::test_kit::n;
use crate::trust::{Judged, Verified};
use crate::wire::{
    EpochId, GrantAsk, encode_seal_key, log_name, parse_log_name, parse_seal_prefix, seal_key_name,
};

/// The space the cases run in.
pub(crate) const SPACE: &str = "/alice/32=data/notes";

/// The space as a name.
pub(crate) fn space() -> Name {
    n(SPACE)
}

/// What the network does with an Interest.
pub(crate) enum Reply {
    /// Answer with this Data packet.
    Data(Bytes),
    /// Say nothing: the Interest times out.
    Silent,
    /// Answer with a Nack.
    Nack(NackReason),
}

type Script = Box<dyn Fn(&Name) -> Reply + Send + Sync>;

/// One face of a device, as the forwarder sees it.
pub(crate) struct Wire {
    /// Every Interest sent, in order, and when.
    asked: Mutex<Vec<(Name, tokio::time::Instant)>>,
    /// The Data and Nack packets the device sent: its answers.
    answers: Mutex<Vec<Bytes>>,
    script: Mutex<Script>,
    delay: Mutex<Duration>,
    live: Arc<AtomicUsize>,
    peak: AtomicUsize,
    inbound: mpsc::UnboundedSender<Bytes>,
    rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<Bytes>>,
}

impl Wire {
    /// A face that answers every Interest with a Nack, no route, until a
    /// case scripts it.
    pub(crate) fn new() -> Arc<Wire> {
        let (inbound, rx) = mpsc::unbounded_channel();
        Arc::new(Wire {
            asked: Mutex::new(Vec::new()),
            answers: Mutex::new(Vec::new()),
            script: Mutex::new(Box::new(|_| Reply::Nack(NackReason::NoRoute))),
            delay: Mutex::new(Duration::from_millis(5)),
            live: Arc::new(AtomicUsize::new(0)),
            peak: AtomicUsize::new(0),
            inbound,
            rx: tokio::sync::Mutex::new(rx),
        })
    }

    /// What the network answers from now on.
    pub(crate) fn script(&self, f: impl Fn(&Name) -> Reply + Send + Sync + 'static) {
        *self.script.lock() = Box::new(f);
    }

    /// How long a scripted answer takes.
    pub(crate) fn delay(&self, d: Duration) {
        *self.delay.lock() = d;
    }

    /// An Interest from the network for the device's own server.
    pub(crate) fn inject(&self, interest: Bytes) {
        let _ = self.inbound.send(interest);
    }

    /// The names asked so far.
    pub(crate) fn names(&self) -> Vec<Name> {
        self.asked.lock().iter().map(|(n, _)| n.clone()).collect()
    }

    /// When each Interest was sent.
    pub(crate) fn times(&self) -> Vec<(Name, tokio::time::Instant)> {
        self.asked.lock().clone()
    }

    /// How many Interests were sent for names under `prefix`.
    pub(crate) fn count(&self, prefix: &Name) -> usize {
        self.asked
            .lock()
            .iter()
            .filter(|(n, _)| n.has_prefix(prefix))
            .count()
    }

    /// How many Interests were sent in all.
    pub(crate) fn total(&self) -> usize {
        self.asked.lock().len()
    }

    /// The most Interests that were unanswered at once.
    pub(crate) fn peak(&self) -> usize {
        self.peak.load(Ordering::Relaxed)
    }

    /// The Data packet the device answered with at position `at` of its
    /// answers (a Nack is `None`).
    pub(crate) fn answer_at(&self, at: usize) -> Option<Data> {
        Data::decode(self.answers.lock().get(at)?.clone()).ok()
    }

    /// How many answers (Data or Nack) the device sent.
    pub(crate) fn answers(&self) -> usize {
        self.answers.lock().len()
    }
}

#[async_trait::async_trait]
impl Connection for Wire {
    async fn send(&self, wire: Bytes) -> Result<(), AppError> {
        let Ok(interest) = Interest::decode(wire.clone()) else {
            self.answers.lock().push(wire);
            return Ok(());
        };
        let name = (*interest.name).clone();
        self.asked
            .lock()
            .push((name.clone(), tokio::time::Instant::now()));
        let reply = (self.script.lock())(&name);
        let delay = *self.delay.lock();
        let inbound = self.inbound.clone();
        match reply {
            Reply::Silent => {}
            Reply::Data(data) => {
                let live = self.live.fetch_add(1, Ordering::Relaxed) + 1;
                self.peak.fetch_max(live, Ordering::Relaxed);
                let counter = Arc::clone(&self.live);
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let _ = inbound.send(data);
                    counter.fetch_sub(1, Ordering::Relaxed);
                });
            }
            Reply::Nack(reason) => {
                let nack = encode_lp_nack(reason, &wire);
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let _ = inbound.send(nack);
                });
            }
        }
        Ok(())
    }

    async fn recv(&self) -> Option<Bytes> {
        self.rx.lock().await.recv().await
    }

    async fn register_prefix(&self, _prefix: &Name) -> Result<(), AppError> {
        Ok(())
    }
}

/// A sync face that records what is registered on it and what is sent, and
/// hears nothing.
pub(crate) struct Face {
    registered: Mutex<Vec<Name>>,
    sent: Mutex<Vec<Name>>,
}

impl Face {
    pub(crate) fn new() -> Arc<Face> {
        Arc::new(Face {
            registered: Mutex::new(Vec::new()),
            sent: Mutex::new(Vec::new()),
        })
    }

    pub(crate) fn registered(&self) -> Vec<Name> {
        self.registered.lock().clone()
    }

    /// The Interests sent below `prefix`.
    pub(crate) fn sent_in(&self, prefix: &Name) -> usize {
        self.sent
            .lock()
            .iter()
            .filter(|n| n.has_prefix(prefix))
            .count()
    }
}

#[async_trait::async_trait]
impl Connection for Face {
    async fn send(&self, wire: Bytes) -> Result<(), AppError> {
        if let Ok(interest) = Interest::decode(wire) {
            self.sent.lock().push((*interest.name).clone());
        }
        Ok(())
    }
    async fn recv(&self) -> Option<Bytes> {
        futures::future::pending().await
    }
    async fn register_prefix(&self, prefix: &Name) -> Result<(), AppError> {
        self.registered.lock().push(prefix.clone());
        Ok(())
    }
}

/// An entry packet of `device`'s log in the case's space: `body` is its
/// verdict for the toy log.
pub(crate) fn entry(device: &str, seq: u64, body: &[u8]) -> Bytes {
    DataBuilder::new(log_name(&n(device), &space(), seq), body).sign_digest_sha256()
}

/// A genuine entry.
pub(crate) fn genuine(device: &str, seq: u64) -> Bytes {
    entry(device, seq, b"g")
}

/// A genuine entry that declares nothing exists between `after` and itself.
pub(crate) fn declaring(device: &str, seq: u64, after: u64) -> Bytes {
    let mut body = vec![b'v'];
    body.extend_from_slice(&after.to_be_bytes());
    entry(device, seq, &body)
}

/// An entry that does not verify.
pub(crate) fn forged(device: &str, seq: u64) -> Bytes {
    entry(device, seq, b"f")
}

/// The toy log's state.
#[derive(Default)]
pub(crate) struct Toy {
    held: BTreeMap<Name, BTreeSet<u64>>,
    voids: BTreeMap<Name, BTreeSet<u64>>,
    /// The highest counter heard of this device's own name.
    pub own_heard: u64,
    pub head: u64,
    /// The seq this device reserved: what it could have signed.
    pub reserved: u64,
    /// Exact wants of a removed writer's cut: `(device, seq, signed digest)`,
    /// listed while the seq is not held.
    pub exact: Vec<(Name, u64, [u8; 32])>,
    /// Seqs the log answers `Duplicate` for without holding them.
    pub stuck: BTreeSet<(Name, u64)>,
    /// How many packets other than an exact want's were handed to `take`.
    pub evidence: usize,
    /// What `take` was handed as a probe (fetched only because a counter
    /// named it), in order, as `(device, seq)`.
    pub probed: Vec<(Name, u64)>,
    /// The devices the toy vouches for.
    pub vouched: BTreeSet<Name>,
    /// The devices that stand as relays, and whether first.
    pub standing: BTreeMap<Name, bool>,
    /// What `take` was handed, in order, as `(device, seq)`.
    pub taken: Vec<(Name, u64)>,
    /// What the log applied.
    pub applied: Vec<(Name, u64)>,
    /// The counters the host was told, in order.
    pub counters: Vec<(Name, u64)>,
    /// Blobs the next applied entry reports.
    pub blobs_on_take: Vec<Blob>,
    /// Blobs listed as owed.
    pub blobs_owed: Vec<Blob>,
    /// Assemblies handed over.
    pub assembled: Vec<EntryId>,
    /// The pieces the host was told to keep, by name.
    pub stored: BTreeMap<Name, Bytes>,
    /// How many batches of pieces it was handed.
    pub keeps: usize,
    /// The epochs whose key is owed.
    pub owed: Vec<EpochId>,
    /// The grants `key_arrived` was handed: `(epoch, name)`.
    pub arrived: Vec<(EpochId, Name)>,
    /// Whether a granted key matches (the toy has no check).
    pub key_matches: bool,
    /// What `may_grant` says, per call, from the front; the last repeats.
    pub grant_says: Vec<Result<(), GrantRefusal>>,
    /// The packets the host serves: `(device, seq)`.
    pub served: BTreeMap<(Name, u64), Bytes>,
    /// The pieces the host serves, by name.
    pub pieces: BTreeMap<Name, Bytes>,
    /// This device's seal key packet.
    pub seal: Option<Bytes>,
    /// The validity the toy gives a device packet: the device it is of, or
    /// refused.
    pub device_packets_valid: bool,
    /// Whether the key of every device packet has lapsed by the toy judge's clock (its
    /// certificate ended), which refuses the packet as `Lapsed` and nothing else.
    pub lapsed: bool,
    /// How many times `may_grant` was asked before the asker's key was known.
    pub grant_asks: usize,
    /// The keys `note_grantee` was told of, in order.
    pub grantees: Vec<Name>,
    /// Why `note_grantee` refuses, when the toy's record is full.
    pub grantees_full: Option<String>,
    /// How many certificates each `validate_asker_packet` was handed, in order.
    pub chains_seen: Vec<usize>,
    /// The certificates the toy gives as this device's own signer chain.
    pub own_chain: Vec<Bytes>,
    /// The generation of the judge the toy reports.
    pub generation: u64,
    /// The keys the toy says are revoked.
    pub revoked_keys: BTreeSet<Name>,
    /// The seal keys the grants the toy made were wrapped to.
    pub granted_to: Vec<[u8; 32]>,
    /// The key whose certificate every entry's judgement waits for, until a certificate
    /// for it is taken (`take` answers `Pending(Chain)` meanwhile).
    pub waits_for: Option<Name>,
    /// The certificates the host serves as held copies, by the key or certificate name asked.
    pub certs: BTreeMap<Name, Bytes>,
    /// The certificate packets `take_certificate` was handed, in order.
    pub certs_offered: Vec<Bytes>,
}

/// What the network half asks of the node, as the toy host answers it: the
/// seam the node's own methods ([`crate::node::NodeInner`]) are put behind in
/// tests only (`sync::HostRef`); production calls them directly. `space` is
/// a space name the node has open; for one it does not hold each method
/// answers with nothing.
#[async_trait::async_trait]
pub(crate) trait Host: Send + Sync + 'static {
    fn device(&self) -> &Name;
    async fn take(&self, space: &Name, wire: Bytes, probe: bool) -> Taken;
    fn missing(&self, space: &Name) -> Vec<Want>;
    fn high(&self, space: &Name, device: &Name) -> u64;
    fn head(&self, space: &Name) -> u64;
    fn note_own_counter(&self, space: &Name, seen: u64);
    fn vouched(&self, space: &Name, device: &Name) -> bool;
    fn standing(&self, space: &Name, device: &Name) -> Option<bool>;
    fn served(&self, space: &Name, device: &Name, seq: u64) -> Option<Bytes>;
    fn served_piece(&self, space: &Name, device: &Name, seq: u64, piece: &Name) -> Option<Bytes>;
    fn seal_key_packet(&self, name: &Name) -> Option<Bytes>;
    fn blobs(&self, space: &Name) -> Vec<Blob>;
    fn still_owed(&self, space: &Name, id: &EntryId) -> bool;
    fn held_piece(&self, space: &Name, name: &Name) -> Option<Bytes>;
    fn keep_pieces(&self, space: &Name, ops: Vec<StoreOp>);
    fn assembled(&self, space: &Name, blob: &Blob) -> bool;
    fn owed_keys(&self, space: &Name) -> Vec<EpochId>;
    fn seal_public(&self) -> [u8; 32];
    async fn validate_device_packet(&self, space: &Name, data: &Data, device: &Name) -> Judged;
    async fn validate_asker_packet(
        &self,
        space: &Name,
        data: &Data,
        device: &Name,
        chain: &[Bytes],
    ) -> Judged;
    /// The certificates of this device's signing key and its issuers, leaf first, as far as the
    /// node holds them: what a grant ask carries.
    fn signer_chain(&self) -> Vec<Bytes>;
    fn note_grantee(&self, space: &Name, key: &Name, ask: &GrantAsk) -> Result<(), String>;
    fn key_arrived(&self, space: &Name, epoch: &EpochId, name: &Name, content: Bytes) -> bool;
    fn generation(&self) -> u64;
    fn may_grant(
        &self,
        space: &Name,
        epoch: &EpochId,
        asker: &Name,
        key: Option<&Name>,
    ) -> Result<(), GrantRefusal>;
    fn grant_packet(
        &self,
        space: &Name,
        epoch: &EpochId,
        asker: &Name,
        key: &Name,
        to: &[u8; 32],
        name: &Name,
    ) -> Option<Bytes>;
    async fn missing_certificate(&self, space: &Name, wire: &Bytes) -> Option<Name>;
    fn take_certificate(&self, space: &Name, wire: &Bytes, missing: &Name, cert: Bytes) -> bool;
    fn held_certificate(&self, name: &Name) -> Option<Bytes>;
}

/// The toy host.
pub(crate) struct Toyhost {
    device: Name,
    pub st: Mutex<Toy>,
}

impl Toyhost {
    pub(crate) fn new(device: &str) -> Arc<Toyhost> {
        Arc::new(Toyhost {
            device: n(device),
            st: Mutex::new(Toy {
                key_matches: true,
                device_packets_valid: true,
                seal: Some(
                    DataBuilder::new(
                        seal_key_name(&n(device), &[7; 32]),
                        &encode_seal_key(&[7; 32]),
                    )
                    .sign_digest_sha256(),
                ),
                ..Toy::default()
            }),
        })
    }

    /// Hold seqs `1..=up_to` of `device` already.
    pub(crate) fn hold(&self, device: &str, up_to: u64) {
        let mut st = self.st.lock();
        st.held.entry(n(device)).or_default().extend(1..=up_to);
    }

    /// Hold the one seq `seq` of `device`: a tip with a hole below it.
    pub(crate) fn hold_at(&self, device: &str, seq: u64) {
        let mut st = self.st.lock();
        st.held.entry(n(device)).or_default().insert(seq);
    }

    pub(crate) fn holds(&self, device: &str, seq: u64) -> bool {
        self.st
            .lock()
            .held
            .get(&n(device))
            .is_some_and(|h| h.contains(&seq))
    }

    pub(crate) fn held_count(&self, device: &str) -> usize {
        self.st.lock().held.get(&n(device)).map_or(0, |h| h.len())
    }
}

/// The highest seq of `device` the toy log asks for without a probe: the
/// highest it holds, and for this device its own counter as far as it
/// reserved (as `Log::high`).
fn walked(st: &Toy, me: &Name, device: &Name) -> u64 {
    let held = st
        .held
        .get(device)
        .and_then(|h| h.last().copied())
        .unwrap_or(0);
    if device == me {
        held.max(st.own_heard.min(st.reserved))
    } else {
        held
    }
}

#[async_trait::async_trait]
impl Host for Toyhost {
    fn device(&self) -> &Name {
        &self.device
    }

    async fn take(&self, _space: &Name, wire: Bytes, probe: bool) -> Taken {
        let Ok(data) = Data::decode(wire) else {
            return Taken::Decided {
                outcome: Outcome::Refused(Refusal::BadSignature),
                blobs: Vec::new(),
            };
        };
        let Some(log) = parse_log_name(&data.name) else {
            return Taken::Decided {
                outcome: Outcome::Refused(Refusal::BadSignature),
                blobs: Vec::new(),
            };
        };
        let mut st = self.st.lock();
        st.taken.push((log.device.clone(), log.seq));
        if probe {
            st.probed.push((log.device.clone(), log.seq));
        }
        if st.waits_for.is_some() {
            return Taken::Pending(crate::trust::Waiting::Chain);
        }
        let digest = crate::wire::signed_digest_of(&data);
        let exact = st
            .exact
            .iter()
            .find(|(d, s, _)| *d == log.device && *s == log.seq)
            .map(|(_, _, want)| *want);
        if exact.is_some_and(|want| want != digest) {
            st.evidence += 1;
            return Taken::Decided {
                outcome: Outcome::Evidence,
                blobs: Vec::new(),
            };
        }
        if st.stuck.contains(&(log.device.clone(), log.seq)) {
            return Taken::Decided {
                outcome: Outcome::Duplicate,
                blobs: Vec::new(),
            };
        }
        let body = data.content().cloned().unwrap_or_default();
        match body.first() {
            Some(b'g') | Some(b'v') => {}
            _ => {
                return Taken::Decided {
                    outcome: Outcome::Refused(Refusal::BadSignature),
                    blobs: Vec::new(),
                };
            }
        }
        if body.first() == Some(&b'v') {
            let after = u64::from_be_bytes(body[1..9].try_into().unwrap());
            st.voids
                .entry(log.device.clone())
                .or_default()
                .extend(after + 1..log.seq);
        }
        let fresh = st
            .held
            .entry(log.device.clone())
            .or_default()
            .insert(log.seq);
        if !fresh {
            return Taken::Decided {
                outcome: Outcome::Duplicate,
                blobs: Vec::new(),
            };
        }
        st.applied.push((log.device, log.seq));
        let blobs = std::mem::take(&mut st.blobs_on_take);
        st.blobs_owed.extend(blobs.iter().cloned());
        Taken::Decided {
            outcome: Outcome::Applied,
            blobs,
        }
    }

    fn missing(&self, _space: &Name) -> Vec<Want> {
        let st = self.st.lock();
        let mut out = Vec::new();
        let devices: BTreeSet<Name> = st
            .held
            .keys()
            .cloned()
            .chain(std::iter::once(self.device.clone()))
            .collect();
        for device in &devices {
            let high = walked(&st, &self.device, device);
            let covered: BTreeSet<u64> = st
                .held
                .get(device)
                .into_iter()
                .chain(st.voids.get(device))
                .flatten()
                .copied()
                .filter(|seq| *seq <= high)
                .collect();
            let mut next = 1;
            for seq in covered {
                if seq > next {
                    out.push(Want {
                        device: device.clone(),
                        first: next,
                        last: seq - 1,
                        digest: None,
                    });
                }
                next = seq + 1;
            }
            if next <= high {
                out.push(Want {
                    device: device.clone(),
                    first: next,
                    last: high,
                    digest: None,
                });
            }
        }
        for (device, seq, digest) in &st.exact {
            if !st.held.get(device).is_some_and(|h| h.contains(seq)) {
                out.push(Want {
                    device: device.clone(),
                    first: *seq,
                    last: *seq,
                    digest: Some(crate::log::Pin::Signed(*digest)),
                });
            }
        }
        out
    }

    fn high(&self, _space: &Name, device: &Name) -> u64 {
        walked(&self.st.lock(), &self.device, device)
    }

    fn head(&self, _space: &Name) -> u64 {
        self.st.lock().head
    }

    fn note_own_counter(&self, _space: &Name, seen: u64) {
        let mut st = self.st.lock();
        st.counters.push((self.device.clone(), seen));
        st.own_heard = st.own_heard.max(seen);
    }

    fn vouched(&self, _space: &Name, device: &Name) -> bool {
        let st = self.st.lock();
        st.vouched.contains(device) || st.held.get(device).is_some_and(|h| !h.is_empty())
    }

    fn standing(&self, _space: &Name, device: &Name) -> Option<bool> {
        self.st.lock().standing.get(device).copied()
    }

    fn served(&self, _space: &Name, device: &Name, seq: u64) -> Option<Bytes> {
        self.st.lock().served.get(&(device.clone(), seq)).cloned()
    }

    fn served_piece(&self, _space: &Name, device: &Name, seq: u64, piece: &Name) -> Option<Bytes> {
        let st = self.st.lock();
        st.served.get(&(device.clone(), seq))?;
        st.pieces.get(piece).cloned()
    }

    fn seal_key_packet(&self, name: &Name) -> Option<Bytes> {
        let st = self.st.lock();
        let packet = st.seal.clone()?;
        // As the node: the packet's own name, or the keyless `<D>/32=seal` of this device.
        let keyless = parse_seal_prefix(name).is_some_and(|device| device == self.device);
        (keyless || Data::decode(packet.clone()).ok()?.name.as_ref() == name).then_some(packet)
    }

    fn blobs(&self, _space: &Name) -> Vec<Blob> {
        self.st.lock().blobs_owed.clone()
    }

    fn still_owed(&self, _space: &Name, id: &EntryId) -> bool {
        self.st.lock().blobs_owed.iter().any(|b| b.id == *id)
    }

    fn held_piece(&self, _space: &Name, name: &Name) -> Option<Bytes> {
        self.st.lock().stored.get(name).cloned()
    }

    fn keep_pieces(&self, _space: &Name, ops: Vec<StoreOp>) {
        let mut st = self.st.lock();
        st.keeps += 1;
        for op in ops {
            if let StoreOp::Insert(name, wire) = op {
                st.stored.insert(name, wire);
            }
        }
    }

    fn assembled(&self, _space: &Name, blob: &Blob) -> bool {
        let mut st = self.st.lock();
        st.blobs_owed.retain(|b| b.id != blob.id);
        st.assembled.push(blob.id.clone());
        true
    }

    fn owed_keys(&self, _space: &Name) -> Vec<EpochId> {
        self.st.lock().owed.clone()
    }

    fn seal_public(&self) -> [u8; 32] {
        [7; 32]
    }

    async fn validate_device_packet(&self, _space: &Name, _data: &Data, device: &Name) -> Judged {
        if self.st.lock().lapsed {
            return Judged::Refused(Refusal::Lapsed {
                not_after: Timestamp(1_000),
                now: Timestamp(2_000),
            });
        }
        if !self.st.lock().device_packets_valid {
            return Judged::Refused(Refusal::BadSignature);
        }
        Judged::Valid(Verified {
            key: device.clone().append("KEY").append("1"),
            device: device.clone(),
            person: Name::from_components(device.components()[..1].iter().cloned()),
            key_digest: [0; 32],
            owner_capable: true,
            tip: None,
        })
    }

    async fn validate_asker_packet(
        &self,
        space: &Name,
        data: &Data,
        device: &Name,
        chain: &[Bytes],
    ) -> Judged {
        self.st.lock().chains_seen.push(chain.len());
        self.validate_device_packet(space, data, device).await
    }

    fn signer_chain(&self) -> Vec<Bytes> {
        self.st.lock().own_chain.clone()
    }

    fn note_grantee(&self, _space: &Name, key: &Name, _ask: &GrantAsk) -> Result<(), String> {
        let mut st = self.st.lock();
        if let Some(why) = st.grantees_full.clone() {
            return Err(why);
        }
        st.grantees.push(key.clone());
        Ok(())
    }

    fn key_arrived(&self, _space: &Name, epoch: &EpochId, name: &Name, _content: Bytes) -> bool {
        let mut st = self.st.lock();
        st.arrived.push((epoch.clone(), name.clone()));
        let ok = st.key_matches;
        if ok {
            st.owed.retain(|e| e != epoch);
        }
        ok
    }

    fn generation(&self) -> u64 {
        self.st.lock().generation
    }

    fn may_grant(
        &self,
        _space: &Name,
        _epoch: &EpochId,
        _asker: &Name,
        key: Option<&Name>,
    ) -> Result<(), GrantRefusal> {
        let mut st = self.st.lock();
        if let Some(key) = key {
            return match st.revoked_keys.contains(key) {
                true => Err(GrantRefusal::AskerKeyRevoked),
                false => Ok(()),
            };
        }
        st.grant_asks += 1;
        match st.grant_says.len() {
            0 => Ok(()),
            1 => st.grant_says[0],
            _ => st.grant_says.remove(0),
        }
    }

    fn grant_packet(
        &self,
        _space: &Name,
        _epoch: &EpochId,
        _asker: &Name,
        _key: &Name,
        to: &[u8; 32],
        name: &Name,
    ) -> Option<Bytes> {
        self.st.lock().granted_to.push(*to);
        Some(DataBuilder::new(name.clone(), b"a key, wrapped").sign_digest_sha256())
    }

    async fn missing_certificate(&self, _space: &Name, _wire: &Bytes) -> Option<Name> {
        self.st.lock().waits_for.clone()
    }

    /// A packet named under the key whose body is `cert` is the certificate; one whose body
    /// is `forged` is taken (as an unverified certificate is) and the judgement still waits;
    /// any other is not taken.
    fn take_certificate(&self, _space: &Name, _wire: &Bytes, missing: &Name, cert: Bytes) -> bool {
        let mut st = self.st.lock();
        st.certs_offered.push(cert.clone());
        let Ok(data) = Data::decode(cert) else {
            return false;
        };
        if !data.name.has_prefix(missing) {
            return false;
        }
        match data.content().map(|c| c.as_ref()) {
            Some(b"cert") => {
                st.waits_for = None;
                true
            }
            Some(b"forged") => true,
            _ => false,
        }
    }

    fn held_certificate(&self, name: &Name) -> Option<Bytes> {
        self.st.lock().certs.get(name).cloned()
    }
}

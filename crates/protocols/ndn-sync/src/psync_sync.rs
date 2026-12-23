//! PSync FullProducer network protocol — wires `PSyncNode` + `Ibf` to
//! Interest/Data exchange. Wire format per
//! `PSync/PSync/full-producer.cpp`:
//!
//! - Sync Interest:
//!   `/<sync-prefix>/<IBF-component>/<numCumulativeElements>` where
//!   `<IBF-component>` is the IBLT as 12-byte big-endian triples
//!   `(count, keySum, keyCheck)`, zlib-compressed, in a
//!   GenericNameComponent (`PSync/detail/iblt.cpp::appendToName`).
//! - Sync Data: `PSyncContent` TLV (0x80) wrapping Name TLVs. The
//!   Data name is `<interest-name>/<version>/<seg=0>` and requires
//!   `CanBePrefix` on the Sync Interest so NFD satisfies the PIT
//!   entry with the longer name
//!   (`PSync/detail/state.hpp:27`, `segment-publisher.cpp:37`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use ndn_packet::Name;
use ndn_packet::encode::{DataBuilder, InterestBuilder};

use crate::murmur3::{N_HASHCHECK, murmur3_x86_32};
use crate::protocol::{SyncHandle, SyncUpdate};
use crate::psync::{Ibf, PSyncNode};
use crate::rt::{self, Instant};
use crate::tlv::{decode_nni, encode_nni};

/// Generic NameComponent TLV-TYPE (0x08) — the component a PSync `seq`
/// rides in (`appendNumber`).
const T_GENERIC: u64 = 0x08;

/// Split a published/learned name into `(prefix, seq)` when it ends with a
/// generic NonNegativeInteger component (the PSync `<prefix>/<seq>`
/// convention, ndn-cxx `appendNumber`). `None` for an unversioned name.
pub(crate) fn parse_prefix_seq(name: &Name) -> Option<(Name, u64)> {
    let comps = name.components();
    let last = comps.last()?;
    if last.typ != T_GENERIC || !matches!(last.value.len(), 1 | 2 | 4 | 8) {
        return None;
    }
    let seq = decode_nni(&last.value);
    let prefix = Name::from_components(comps[..comps.len() - 1].iter().cloned());
    Some((prefix, seq))
}

/// `prefix/<seq-as-generic-NNI>` — inverse of [`parse_prefix_seq`].
pub(crate) fn append_seq(prefix: &Name, seq: u64) -> Name {
    prefix
        .clone()
        .append_component(ndn_packet::NameComponent::generic(Bytes::from(encode_nni(
            seq,
        ))))
}

/// PSync `ProducerBase` (C++ `PSync/producer-base.cpp`): a **bounded**,
/// latest-version set. For a versioned name `<prefix>/<seq>`, publishing
/// or learning a newer seq erases `<prefix>/<oldSeq>` from the IBLT and
/// inserts `<prefix>/<seq>` — so the set is bounded by the number of
/// prefixes, not the total publication count (audit #1). The hash→name
/// table makes every learned name relay-capable (audit #4): a node can
/// answer a reconcile with names it learned from peers, not just its own.
pub(crate) struct ProducerBase {
    node: PSyncNode,
    /// prefix (sans seq) → latest seq.
    prefixes: BTreeMap<Name, u64>,
    /// IBLT hash → the full `<prefix>/<seq>` name (relay-capable).
    hash2name: BTreeMap<u32, Name>,
    /// `<prefix>/<seq>` name → IBLT hash (for erase).
    name2hash: BTreeMap<Name, u32>,
    /// Optional per-name application mapping (in-process fast-path).
    mappings: BTreeMap<u32, Bytes>,
    /// Cumulative element count carried in the Sync Interest
    /// (C++ `m_numOwnElements`; drives the decode-failure heuristic).
    pub(crate) num_own_elements: u64,
}

impl ProducerBase {
    pub(crate) fn new(ibf_count: usize) -> Self {
        Self {
            node: PSyncNode::new(ibf_count),
            prefixes: BTreeMap::new(),
            hash2name: BTreeMap::new(),
            name2hash: BTreeMap::new(),
            mappings: BTreeMap::new(),
            num_own_elements: 0,
        }
    }

    /// Insert/supersede a name. Returns `Some((reported_name, low, high))`
    /// when the set actually advanced; `None` for a stale or duplicate
    /// name. For a versioned name the old version is erased first.
    pub(crate) fn apply(
        &mut self,
        name: &Name,
        mapping: Option<Bytes>,
    ) -> Option<(Name, u64, u64)> {
        match parse_prefix_seq(name) {
            Some((prefix, seq)) => {
                let old = self.prefixes.get(&prefix).copied().unwrap_or(0);
                if seq <= old {
                    return None; // stale / duplicate
                }
                if old != 0 {
                    let old_name = append_seq(&prefix, old);
                    if let Some(h) = self.name2hash.remove(&old_name) {
                        self.node.remove(h);
                        self.hash2name.remove(&h);
                        self.mappings.remove(&h);
                    }
                }
                let h = hash_name(name);
                self.node.insert(h);
                self.hash2name.insert(h, name.clone());
                self.name2hash.insert(name.clone(), h);
                if let Some(m) = mapping {
                    self.mappings.insert(h, m);
                }
                self.prefixes.insert(prefix, seq);
                self.num_own_elements = self.num_own_elements.saturating_add(seq - old);
                Some((name.clone(), old + 1, seq))
            }
            None => {
                // Unversioned name: insert once (no version churn).
                let h = hash_name(name);
                if self.node.contains(h) {
                    return None;
                }
                self.node.insert(h);
                self.hash2name.insert(h, name.clone());
                self.name2hash.insert(name.clone(), h);
                if let Some(m) = mapping {
                    self.mappings.insert(h, m);
                }
                self.num_own_elements = self.num_own_elements.saturating_add(1);
                Some((name.clone(), 0, 0))
            }
        }
    }

    /// What [`apply`](Self::apply) would report of `name`, applying nothing.
    fn news(&self, name: &Name) -> Option<(Name, u64, u64)> {
        match parse_prefix_seq(name) {
            Some((prefix, seq)) => {
                let old = self.prefixes.get(&prefix).copied().unwrap_or(0);
                (seq > old).then(|| (name.clone(), old + 1, seq))
            }
            None => (!self.node.contains(hash_name(name))).then(|| (name.clone(), 0, 0)),
        }
    }

    pub(crate) fn names_for_hashes(&self, hashes: &BTreeSet<u32>) -> Vec<Name> {
        hashes
            .iter()
            .filter_map(|h| self.hash2name.get(h).cloned())
            .collect()
    }

    /// The whole current set (decode-failure full-state response).
    pub(crate) fn state_names(&self) -> Vec<Name> {
        self.hash2name.values().cloned().collect()
    }

    pub(crate) fn build_ibf(&self) -> Ibf {
        self.node.build_ibf()
    }

    pub(crate) fn reconcile(&self, peer: &Ibf) -> Option<(BTreeSet<u32>, BTreeSet<u32>)> {
        self.node.reconcile(peer)
    }

    pub(crate) fn mapping_for(&self, name: &Name) -> Option<Bytes> {
        self.name2hash
            .get(name)
            .and_then(|h| self.mappings.get(h).cloned())
    }
}

/// A held Sync Interest (no diff at receipt). Satisfied when a later
/// publish/learn makes our set differ from `peer_ibf` (audit #3).
struct PendingEntry {
    peer_ibf: Ibf,
    expires_at: Instant,
}

#[derive(Clone, Debug)]
pub struct PSyncConfig {
    /// Default 1 s (`SYNC_INTEREST_LIFETIME`).
    pub sync_interval: Duration,
    /// Default 200 ms.
    pub jitter_ms: u64,
    /// Default 80 (C++ `FullProducer::Options::ibfCount`); actual cell
    /// count is `ibf_count + ibf_count/2` rounded to a multiple of 3.
    pub ibf_count: usize,
    pub channel_capacity: usize,
    /// Max `PSyncContent` bytes per Sync Data segment; a larger state
    /// reply is split into `<interest>/<v>/seg=i` and served from a
    /// segment store (C++ `SegmentPublisher`). Default 7000.
    pub max_segment_size: usize,
    /// Take a name learned from a peer into the set only once it is
    /// published here too ([`SyncHandle::publish`]). Sync Data is anybody's
    /// to make, and in the set a number nobody published hides every genuine
    /// one below it, here and at whoever learns it from here; this leaves a
    /// caller that authenticates what the names stand for to say which are
    /// real. Until then a name is reported again each time a peer offers it,
    /// about once a [`sync_interval`](Self::sync_interval). Default `false`:
    /// learned names are taken in at once.
    pub confirm_learned: bool,
}

/// Raw NDN Interest/Data TLV bytes for the PSync task. When `reply` is
/// set, any Sync Data response is sent through the oneshot instead of
/// the outbound channel — used for virtual faces (e.g. `CallbackFace`)
/// that must produce the response synchronously from their callback.
pub struct PSyncInbound {
    pub bytes: Bytes,
    pub reply: Option<oneshot::Sender<Bytes>>,
}

impl From<Bytes> for PSyncInbound {
    fn from(b: Bytes) -> Self {
        Self {
            bytes: b,
            reply: None,
        }
    }
}

impl Default for PSyncConfig {
    fn default() -> Self {
        Self {
            sync_interval: Duration::from_secs(1),
            jitter_ms: 200,
            ibf_count: 80,
            channel_capacity: 256,
            max_segment_size: 7000,
            confirm_learned: false,
        }
    }
}

/// Spawn the PSync background task: periodic IBLT-carrying Sync
/// Interests, IBLT subtract-and-reply, and `SyncUpdate` emission for
/// new names returned in Sync Data.
pub fn join_psync_group(
    group: Name,
    send: mpsc::Sender<Bytes>,
    recv: mpsc::Receiver<PSyncInbound>,
    config: PSyncConfig,
) -> SyncHandle {
    let cancel = CancellationToken::new();
    let (update_tx, update_rx) = mpsc::channel(config.channel_capacity);
    let (publish_tx, publish_rx) = mpsc::channel(64);

    let task_cancel = cancel.clone();
    rt::spawn(async move {
        psync_task(
            group,
            send,
            recv,
            publish_rx,
            update_tx,
            config,
            task_cancel,
        )
        .await;
    });

    SyncHandle::new(update_rx, publish_tx, cancel)
}

/// How long a no-diff Sync Interest is held before expiry (≈ the Interest
/// lifetime we emit). On a later publish/learn it's satisfied early.
const PENDING_LIFETIME: Duration = Duration::from_millis(1100);

/// Consumer-side correlator: a segment Interest name → the oneshot that the
/// recv loop fulfils when its Data wire arrives. Shared with the spawned
/// reassembly task so the loop never blocks waiting for its own segments.
type SegPending = Arc<Mutex<HashMap<Name, oneshot::Sender<Bytes>>>>;

/// The most segments of one reply fetched. Of the reference's (4400 octets,
/// `segment-publisher.cpp`) that is 280 kB: 4000 names of 70 octets, were
/// they not even compressed.
const MAX_STATE_SEGMENTS: u64 = 64;

/// Cap on the producer's served-segment store (bounded like the IBF set).
const SEG_STORE_CAP: usize = 512;

async fn psync_task(
    group: Name,
    send: mpsc::Sender<Bytes>,
    mut recv: mpsc::Receiver<PSyncInbound>,
    mut publish_rx: mpsc::Receiver<(Name, Option<bytes::Bytes>)>,
    update_tx: mpsc::Sender<SyncUpdate>,
    config: PSyncConfig,
    cancel: CancellationToken,
) {
    let mut pb = ProducerBase::new(config.ibf_count);
    let mut pending: BTreeMap<Name, PendingEntry> = BTreeMap::new();
    // Producer: segments of large Sync Data we've sent, served on re-fetch.
    let mut seg_store: BTreeMap<Name, Bytes> = BTreeMap::new();
    // Consumer: in-flight segment fetches keyed by segment name.
    let seg_pending: SegPending = Arc::new(Mutex::new(HashMap::new()));
    // Reassembled multi-segment replies flow back here from spawned fetchers.
    let (reasm_tx, mut reasm_rx) = mpsc::channel::<Vec<Name>>(64);
    // Shared with the reassembly under way, if one is.
    let reassembly = Arc::new(());
    let interval =
        || config.sync_interval + Duration::from_millis(fastrand::u64(0..=config.jitter_ms));
    // Kept across passes: what arrives does not put the next Interest off.
    let mut sync_at = Instant::now() + interval();

    loop {
        tokio::select! {
            // `biased` (see `svs_task`): same order every run. Shutdown, the timer
            // (re-armed when it fires, so it cannot starve the others), the node's
            // own reassemblies and publications, then the network.
            biased;
            _ = cancel.cancelled() => break,

            _ = rt::sleep(sync_at.saturating_duration_since(Instant::now())) => {
                let now = Instant::now();
                sync_at = now + interval();
                pending.retain(|_, e| e.expires_at > now);
                send_sync_interest(&group, &pb, &send).await;
            }

            // A spawned reassembly finished: learn its names like any reply.
            Some(names) = reasm_rx.recv() => {
                apply_learned(&group, &mut pb, &names, &update_tx, &mut pending, &send, &mut seg_store, &config).await;
            }

            Some((pub_name, mapping)) = publish_rx.recv() => {
                if pb.apply(&pub_name, mapping).is_some() {
                    satisfy_pending(&mut pending, &pb, &send, &mut seg_store, &config).await;
                    send_sync_interest(&group, &pb, &send).await;
                }
            }

            Some(inbound) = recv.recv() => {
                let raw = inbound.bytes;
                let reply = inbound.reply;
                if raw.len() > 2 && raw[0] == 0x06 {
                    let Ok(data) = ndn_packet::Data::decode(raw.clone()) else { continue };
                    // Is this the Data for an in-flight segment fetch (#6)?
                    let waiter = seg_pending.lock().await.remove(data.name.as_ref());
                    if let Some(tx) = waiter {
                        let _ = tx.send(raw);
                        continue;
                    }
                    // Otherwise it's a seg=0 Sync Data reply. If it's the head
                    // of a multi-segment reply, fetch + reassemble the rest off
                    // the loop (its segments arrive through this same recv path).
                    match crate::transfer::final_block_segment(&data) {
                        // A head is anybody's to send. One reply is fetched at
                        // a time; another is had for the next Interest.
                        Some(last) if last > 0 => {
                            if last < MAX_STATE_SEGMENTS && Arc::strong_count(&reassembly) == 1 {
                                let busy = Arc::clone(&reassembly);
                                spawn_reassembly(data, last, &send, &seg_pending, &config, reasm_tx.clone(), busy);
                            }
                        }
                        _ => {
                            if let Some(names) = parse_sync_data_names(&raw) {
                                apply_learned(&group, &mut pb, &names, &update_tx, &mut pending, &send, &mut seg_store, &config).await;
                            }
                        }
                    }
                } else if raw.len() > 2 && raw[0] == 0x05 {
                    // Producer: serve a stored segment (seg>=1) verbatim (#6).
                    if let Ok(interest) = ndn_packet::Interest::decode(raw.clone())
                        && let Some(wire) = seg_store.get(interest.name.as_ref()).cloned()
                    {
                        match reply {
                            Some(tx) => { let _ = tx.send(wire); }
                            None => { let _ = send.send(wire).await; }
                        }
                        continue;
                    }
                    handle_sync_interest(&group, &raw, &config, &pb, &mut pending, &send, &mut seg_store, reply).await;
                }
            }
        }
    }
}

/// Apply names learned from a Sync Data reply (relay-capable, #4): advance
/// the bounded set, emit a [`SyncUpdate`] per genuinely-new name, and let a
/// resulting advance satisfy peers' held Interests (#3). Only names the group
/// [`takes_in`](crate::protocol::takes_in) are learned.
#[allow(clippy::too_many_arguments)]
async fn apply_learned(
    group: &Name,
    pb: &mut ProducerBase,
    names: &[Name],
    update_tx: &mpsc::Sender<SyncUpdate>,
    pending: &mut BTreeMap<Name, PendingEntry>,
    send: &mpsc::Sender<Bytes>,
    seg_store: &mut BTreeMap<Name, Bytes>,
    config: &PSyncConfig,
) {
    let mut advanced = false;
    // Unconfirmed names come again and again, and those there is no room for
    // are left out: not always the same ones, or invented names would keep
    // the genuine ones after them out for good.
    let start = match config.confirm_learned {
        true => fastrand::usize(..names.len().max(1)),
        false => 0,
    };
    let (before, from) = names.split_at(start.min(names.len()));
    let in_turn = from.iter().chain(before);
    for name in in_turn.filter(|n| crate::protocol::takes_in(group, n)) {
        let news = match config.confirm_learned {
            true => pb.news(name),
            false => pb.apply(name, None),
        };
        if let Some((rep_name, low, high)) = news {
            let mapping = pb.mapping_for(name);
            let publisher = parse_prefix_seq(name)
                .map(|(p, _)| p.to_string())
                .unwrap_or_else(|| name.to_string());
            let update = SyncUpdate {
                publisher,
                name: rep_name,
                low_seq: low,
                high_seq: high,
                mapping,
                serving_party: None,
            };
            if config.confirm_learned {
                // One that finds no room is offered again. Never waited for:
                // the caller may be waiting for room to confirm another.
                let _ = update_tx.try_send(update);
            } else {
                advanced = true;
                let _ = update_tx.send(update).await;
            }
        }
    }
    if advanced {
        satisfy_pending(pending, pb, send, seg_store, config).await;
    }
}

/// Fetch segments `1..=last` of a multi-segment Sync Data and reassemble the
/// full `PSyncContent` off the driver loop, sending the parsed names back
/// through `reasm_tx`. Runs as its own task so the recv loop stays free to
/// deliver the segment responses it depends on (via `seg_pending`); it holds
/// `busy` until it is done.
fn spawn_reassembly(
    seg0: ndn_packet::Data,
    last: u64,
    send: &mpsc::Sender<Bytes>,
    seg_pending: &SegPending,
    config: &PSyncConfig,
    reasm_tx: mpsc::Sender<Vec<Name>>,
    busy: Arc<()>,
) {
    // `base` is the reply name without its trailing `seg=0` component.
    let base = strip_segment(seg0.name.as_ref());
    let head = seg0.content().cloned().unwrap_or_default();
    let express = seg_express(send.clone(), Arc::clone(seg_pending));
    let window = config.ibf_count.clamp(1, 16);
    rt::spawn(async move {
        let _busy = busy;
        let mut full = head.to_vec();
        // A window at a time, to ask for no more once one did not come.
        for from in (1..=last).step_by(window) {
            let to = last.min(from + window as u64 - 1);
            let express = Arc::clone(&express);
            let segments = crate::transfer::windowed_fetch(&base, from, to, window, express).await;
            for seg in segments {
                match seg {
                    Some(content) => full.extend_from_slice(&content),
                    // A gap leaves the state unreassemblable; drop and retry next tick.
                    None => return,
                }
            }
        }
        if let Some(names) = parse_psync_payload(&Bytes::from(full)) {
            let _ = reasm_tx.send(names).await;
        }
    });
}

/// Build an `Express`(crate::transfer::Express) that emits a segment
/// Interest on `send` and parks a oneshot in `pending` for the recv loop to
/// fulfil, with a timeout fallback.
fn seg_express(send: mpsc::Sender<Bytes>, pending: SegPending) -> crate::transfer::Express {
    Arc::new(move |name: Name| {
        let send = send.clone();
        let pending = Arc::clone(&pending);
        Box::pin(async move {
            let (tx, rx) = oneshot::channel();
            pending.lock().await.insert(name.clone(), tx);
            let interest = InterestBuilder::new(name.clone())
                .lifetime(Duration::from_secs(2))
                .must_be_fresh()
                .build();
            if send.send(interest).await.is_err() {
                pending.lock().await.remove(&name);
                return None;
            }
            let res = tokio::select! {
                // A reply that arrived by the deadline counts: it is polled before the timeout.
                biased;
                r = rx => r.ok(),
                _ = rt::sleep(Duration::from_secs(2)) => None,
            };
            pending.lock().await.remove(&name);
            res
        }) as crate::transfer::ExpressFut
    })
}

/// Drop the trailing `seg=` component of a segmented Data name.
fn strip_segment(name: &Name) -> Name {
    let comps = name.components();
    let end = if comps
        .last()
        .map(|c| c.as_segment().is_some())
        .unwrap_or(false)
    {
        comps.len().saturating_sub(1)
    } else {
        comps.len()
    };
    Name::from_components(comps[..end].iter().cloned())
}

/// Segment `names` into Sync Data, store every segment for re-fetch (bounded),
/// and send `seg=0` now (#6). For a reply that fits one segment this is just
/// "store seg=0, send seg=0" — identical wire to the pre-segmentation path
/// apart from also retaining it for a `CanBePrefix` re-request.
async fn send_state_segmented(
    interest_name: &Name,
    names: &[Name],
    config: &PSyncConfig,
    seg_store: &mut BTreeMap<Name, Bytes>,
    send: &mpsc::Sender<Bytes>,
) {
    let segs = segment_sync_data(interest_name, names, config.max_segment_size);
    if let Some((_, seg0)) = segs.first() {
        let _ = send.send(seg0.clone()).await;
    }
    for (name, wire) in segs {
        if seg_store.len() >= SEG_STORE_CAP
            && !seg_store.contains_key(&name)
            && let Some(victim) = seg_store.keys().next().cloned()
        {
            seg_store.remove(&victim);
        }
        seg_store.insert(name, wire);
    }
}

/// Reply to a Sync Interest per C++ `FullProducer::onSyncInterest`:
/// positive diff ⇒ send those names; no diff ⇒ hold a pending entry
/// (channel path) so a later publish satisfies it (#3); decode failure ⇒
/// if we're not behind (`num_rcvd <= num_own`), send the entire state (#2).
/// A direct-reply (CallbackFace) Interest can't be held, so it always gets
/// an immediate Data (names or an empty PSyncContent).
#[allow(clippy::too_many_arguments)]
async fn handle_sync_interest(
    group: &Name,
    raw: &[u8],
    config: &PSyncConfig,
    pb: &ProducerBase,
    pending: &mut BTreeMap<Name, PendingEntry>,
    send: &mpsc::Sender<Bytes>,
    seg_store: &mut BTreeMap<Name, Bytes>,
    reply: Option<oneshot::Sender<Bytes>>,
) {
    let Some((peer_ibf, num_elems, interest_name)) =
        parse_sync_interest(group, raw, config.ibf_count)
    else {
        return;
    };

    enum Action {
        Send(Vec<Name>),
        HoldPending(Ibf),
        Nothing,
    }

    let action = match pb.reconcile(&peer_ibf) {
        Some((we_have, they_have)) => {
            let names = pb.names_for_hashes(&we_have);
            if !names.is_empty() {
                Action::Send(names)
            } else if they_have.is_empty() {
                Action::HoldPending(peer_ibf) // identical sets — hold until we advance
            } else {
                Action::Nothing // peer is ahead; nothing to offer
            }
        }
        None => {
            // Can't decode the difference. If we're not behind, dump the
            // whole state so the peer resynchronises (#2). Behind a peer that
            // took in names we never will, we stay, and so would it.
            if num_elems <= pb.num_own_elements || config.confirm_learned {
                Action::Send(pb.state_names())
            } else {
                Action::Nothing
            }
        }
    };

    match (action, reply) {
        (Action::Send(names), Some(tx)) => {
            let _ = tx.send(encode_sync_data_names(&interest_name, &names));
        }
        (Action::Send(names), None) => {
            if !names.is_empty() {
                // Segment if the reply exceeds one MTU's worth (#6); stores the
                // segments so a peer's `seg>=1` re-fetch is served.
                send_state_segmented(&interest_name, &names, config, seg_store, send).await;
            }
        }
        (Action::HoldPending(ibf), None) => {
            pending.insert(
                interest_name,
                PendingEntry {
                    peer_ibf: ibf,
                    expires_at: Instant::now() + PENDING_LIFETIME,
                },
            );
        }
        // A synchronous direct-reply face can't be held; answer empty.
        (Action::HoldPending(_) | Action::Nothing, Some(tx)) => {
            let _ = tx.send(encode_sync_data_names(&interest_name, &[]));
        }
        (Action::Nothing, None) => {}
    }
}

/// Walk held Sync Interests; satisfy any whose recomputed diff now yields
/// names we can send (audit #3).
async fn satisfy_pending(
    pending: &mut BTreeMap<Name, PendingEntry>,
    pb: &ProducerBase,
    send: &mpsc::Sender<Bytes>,
    seg_store: &mut BTreeMap<Name, Bytes>,
    config: &PSyncConfig,
) {
    let mut satisfied: Vec<Name> = Vec::new();
    for (iname, entry) in pending.iter() {
        if let Some((we_have, _)) = pb.reconcile(&entry.peer_ibf) {
            let names = pb.names_for_hashes(&we_have);
            if !names.is_empty() {
                send_state_segmented(iname, &names, config, seg_store, send).await;
                satisfied.push(iname.clone());
            }
        }
    }
    for iname in satisfied {
        pending.remove(&iname);
    }
}

async fn send_sync_interest(group: &Name, pb: &ProducerBase, send: &mpsc::Sender<Bytes>) {
    let ibf = pb.build_ibf();
    let ibf_bytes = encode_ibf(&ibf);
    let sync_name = group
        .clone()
        .append(ibf_bytes.as_ref())
        .append(pb.num_own_elements.to_be_bytes());
    // `CanBePrefix` is required because C++ PSync replies with
    // segmented Data named `<interest-name>/<version>/<seg=0>`.
    // `MustBeFresh` is required because that Data carries a 1 s
    // FreshnessPeriod (see `encode_sync_data_names`) — without it
    // intermediate NFDs serve a stale cached response forever.
    let wire = InterestBuilder::new(sync_name)
        .lifetime(Duration::from_millis(1000))
        .can_be_prefix()
        .must_be_fresh()
        .build();
    let _ = send.send(wire).await;
}

/// Cell layout: `count_be(4) + keySum_be(4) + keyCheck_be(4)`, then
/// zlib-compressed (`PSync/detail/iblt.cpp::appendToName`).
pub fn encode_ibf(ibf: &Ibf) -> Bytes {
    let cells = ibf.raw_cells();
    let mut raw = Vec::with_capacity(cells.len() * 12);
    for (count, key_sum, key_check) in &cells {
        raw.extend_from_slice(&count.to_be_bytes());
        raw.extend_from_slice(&key_sum.to_be_bytes());
        raw.extend_from_slice(&key_check.to_be_bytes());
    }
    Bytes::from(zlib_compress(&raw))
}

/// `expected_entries` must match the sender's configuration.
pub fn decode_ibf(compressed: &[u8], expected_entries: usize) -> Option<Ibf> {
    let raw = zlib_decompress(compressed)?;
    let n_cells = raw.len() / 12;
    let expected_ibf = Ibf::from_expected(expected_entries);
    if n_cells == 0 || n_cells != expected_ibf.n_cells() {
        return None;
    }
    let mut cursor = &raw[..];
    let mut cells = Vec::with_capacity(n_cells);
    for _ in 0..n_cells {
        if cursor.len() < 12 {
            return None;
        }
        let count = i32::from_be_bytes([cursor[0], cursor[1], cursor[2], cursor[3]]);
        let key_sum = u32::from_be_bytes([cursor[4], cursor[5], cursor[6], cursor[7]]);
        let key_check = u32::from_be_bytes([cursor[8], cursor[9], cursor[10], cursor[11]]);
        cells.push((count, key_sum, key_check));
        cursor = &cursor[12..];
    }
    Some(Ibf::from_raw_cells(cells))
}

fn zlib_compress(data: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::best());
    enc.write_all(data).expect("zlib compress");
    enc.finish().expect("zlib finish")
}

/// The most a state inflates to: 15,000 names of 70 octets. The largest reply
/// ([`MAX_STATE_SEGMENTS`]) is less than that before compression.
const MAX_INFLATED: usize = 1 << 20;

fn zlib_decompress(data: &[u8]) -> Option<Vec<u8>> {
    let mut dec = ZlibDecoder::new(data).take(MAX_INFLATED as u64 + 1);
    let mut out = Vec::new();
    dec.read_to_end(&mut out).ok()?;
    (out.len() <= MAX_INFLATED).then_some(out)
}

/// `PSyncContent` (0x80) wrapping concatenated Name TLVs, zlib-compressed
/// to match C++ PSync's `CompressionScheme::DEFAULT == ZLIB`
/// (`segment-publisher.cpp` + `util.cpp`).
pub(crate) fn build_psync_content(names: &[Name]) -> Vec<u8> {
    let mut inner = Vec::new();
    for name in names {
        inner.extend_from_slice(&name.encode_to_tlv());
    }
    let mut psync_content = Vec::with_capacity(2 + inner.len());
    psync_content.push(0x80u8);
    write_tlv_varint(&mut psync_content, inner.len());
    psync_content.extend_from_slice(&inner);
    zlib_compress(&psync_content)
}

/// Single Sync Data `<interest_name>/<version>/seg=0` (no segmentation).
/// Used for the in-process direct-reply (CallbackFace) path and tests.
fn encode_sync_data_names(interest_name: &Name, names: &[Name]) -> Bytes {
    segment_sync_data(interest_name, names, usize::MAX)
        .into_iter()
        .next()
        .map(|(_, wire)| wire)
        .unwrap_or_default()
}

/// Segment a state reply into `<interest_name>/<version>/seg=i` Data via
/// the shared [`crate::transfer::segment_blob`]. All segments share one
/// `<version>` so a consumer can fetch the rest after seg=0.
fn segment_sync_data(interest_name: &Name, names: &[Name], max_seg: usize) -> Vec<(Name, Bytes)> {
    let content = build_psync_content(names);
    // web_time::SystemTime delegates to std natively; Date.now() on wasm32.
    let version = web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros() as u64;
    let base = interest_name.clone().append_version(version);
    crate::transfer::segment_blob(&base, &content, max_seg, |name, chunk, last| {
        DataBuilder::new(name.clone(), chunk)
            .freshness(Duration::from_secs(1))
            .final_block_id_typed_seg(last)
            .sign_digest_sha256()
    })
}

/// Write a TLV length field as a minimal varint (NDN TLV encoding).
fn write_tlv_varint(buf: &mut Vec<u8>, n: usize) {
    if n < 0xfd {
        buf.push(n as u8);
    } else if n <= 0xffff {
        buf.push(0xfd);
        buf.extend_from_slice(&(n as u16).to_be_bytes());
    } else {
        buf.push(0xfe);
        buf.extend_from_slice(&(n as u32).to_be_bytes());
    }
}

/// Accepts both `PSyncContent` (0x80) wrapping (C++ PSync) and bare
/// concatenated Name TLVs (ndn-rs↔ndn-rs). C++ PSync also compresses
/// the State payload (CompressionScheme::DEFAULT == ZLIB), so zlib is
/// tried first.
fn parse_sync_data_names(raw: &[u8]) -> Option<Vec<Name>> {
    let data = ndn_packet::Data::decode(Bytes::copy_from_slice(raw)).ok()?;
    parse_psync_payload(data.content()?)
}

/// Parse a (possibly zlib-compressed) `PSyncContent` payload — the
/// reassembled concatenation of segment contents — into Name TLVs.
pub(crate) fn parse_psync_payload(payload: &Bytes) -> Option<Vec<Name>> {
    let content: Bytes = match zlib_decompress(payload) {
        Some(inflated) => Bytes::from(inflated),
        None => payload.clone(),
    };

    let name_cursor: Bytes = if !content.is_empty() && content[0] == 0x80 {
        let (inner_len, hdr) = read_varint_len(&content[1..])?;
        let start = 1 + hdr;
        let end = start + inner_len;
        if content.len() < end {
            return Some(Vec::new());
        }
        content.slice(start..end)
    } else {
        content.clone()
    };

    let mut names = Vec::new();
    let mut cursor = name_cursor;
    while !cursor.is_empty() {
        if cursor.len() < 2 {
            break;
        }
        let type_byte = cursor[0];
        if type_byte != 0x07 {
            break;
        }
        let (len, header_size) = read_varint_len(&cursor[1..])?;
        let total = 1 + header_size + len;
        if cursor.len() < total {
            break;
        }
        let name_bytes = cursor.slice(1 + header_size..total);
        if let Ok(name) = Name::decode(name_bytes) {
            names.push(name);
        }
        cursor = cursor.slice(total..);
    }
    Some(names)
}

/// `(length_value, bytes_consumed)`.
fn read_varint_len(data: &[u8]) -> Option<(usize, usize)> {
    if data.is_empty() {
        return None;
    }
    match data[0] {
        v if v < 0xfd => Some((v as usize, 1)),
        0xfd if data.len() >= 3 => {
            let v = u16::from_be_bytes([data[1], data[2]]) as usize;
            Some((v, 3))
        }
        0xfe if data.len() >= 5 => {
            let v = u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize;
            Some((v, 5))
        }
        _ => None,
    }
}

/// `(peer_ibf, num_cumulative_elements, interest_name)` on success;
/// the interest name forms the response Data name.
fn parse_sync_interest(group: &Name, raw: &[u8], ibf_count: usize) -> Option<(Ibf, u64, Name)> {
    let interest = ndn_packet::Interest::decode(Bytes::copy_from_slice(raw)).ok()?;
    let interest_name = (*interest.name).clone();
    let components = interest_name.components();
    let group_len = group.components().len();
    if components.len() < group_len + 2 {
        return None;
    }
    let ibf_comp = &components[group_len];
    let peer_ibf = decode_ibf(&ibf_comp.value, ibf_count)?;

    let num_comp = &components[group_len + 1];
    let num_elems = parse_be_u64(&num_comp.value).unwrap_or(0);
    Some((peer_ibf, num_elems, interest_name))
}

fn parse_be_u64(b: &[u8]) -> Option<u64> {
    match b.len() {
        1 => Some(b[0] as u64),
        2 => Some(u16::from_be_bytes([b[0], b[1]]) as u64),
        4 => Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64),
        8 => Some(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ])),
        _ => None,
    }
}

/// `MurmurHash3(N_HASHCHECK, name_tlv_value)` matching C++
/// `murmurHash3(N_HASHCHECK, name)` in `PSync/detail/util.cpp`.
/// Hashes the Name TLV *value* (component TLVs), not the outer 0x07.
pub fn hash_name(name: &Name) -> u32 {
    let value_bytes = name_wire_value(name);
    murmur3_x86_32(&value_bytes, N_HASHCHECK)
}

/// Strips the outer `0x07` + length to mirror C++
/// `name.wireEncode().value()`.
pub(crate) fn name_wire_value(name: &Name) -> Bytes {
    let full = name.encode_to_tlv();
    let len_byte = full[1];
    let len_field_size: usize = if len_byte < 0xfd {
        1
    } else if len_byte == 0xfd {
        3
    } else if len_byte == 0xfe {
        5
    } else {
        9
    };
    full.slice(1 + len_field_size..)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hash_name_matches_psync_cpp() {
        let mut name: Name = "/test/memphis".parse().unwrap();
        name = name.append([1u8]);

        let expected: &[u8] = &[
            0x08, 0x04, 0x74, 0x65, 0x73, 0x74, 0x08, 0x07, 0x6d, 0x65, 0x6d, 0x70, 0x68, 0x69,
            0x73, 0x08, 0x01, 0x01,
        ];
        assert_eq!(
            name_wire_value(&name).as_ref(),
            expected,
            "Name TLV value must match hand-encoded bytes"
        );

        let hash = hash_name(&name);
        assert_eq!(
            hash, 0x5C5BF267,
            "hash_name must match C++ test vector keySum"
        );
    }

    #[test]
    fn ibf_encode_decode_roundtrip() {
        let mut ibf = Ibf::from_expected(10);
        let key = 0x5C5BF267u32;
        ibf.insert(key);

        let encoded = encode_ibf(&ibf);
        let decoded = decode_ibf(&encoded, 10).expect("decode must succeed");

        let diff = ibf.subtract(&decoded);
        let (a, b) = diff.decode().expect("diff decode must succeed");
        assert!(
            a.is_empty() && b.is_empty(),
            "round-trip must produce zero diff"
        );
    }

    #[test]
    fn name_wire_value_root_is_empty() {
        let root = Name::root();
        assert!(name_wire_value(&root).is_empty());
    }

    #[test]
    fn hash_name_distinct() {
        let a: Name = "/a/b".parse().unwrap();
        let b: Name = "/a/c".parse().unwrap();
        assert_ne!(hash_name(&a), hash_name(&b));
    }

    /// The publishers `group` learns of from a peer naming `names`.
    async fn learned(group: &str, names: &[&str]) -> Vec<String> {
        let config = PSyncConfig::default();
        let mut pb = ProducerBase::new(config.ibf_count);
        let (update_tx, mut update_rx) = mpsc::channel(8);
        let (send, _sent) = mpsc::channel(8);
        let names: Vec<Name> = names
            .iter()
            .map(|n| n.parse::<Name>().unwrap().append([1u8]))
            .collect();
        apply_learned(
            &group.parse().unwrap(),
            &mut pb,
            &names,
            &update_tx,
            &mut BTreeMap::new(),
            &send,
            &mut BTreeMap::new(),
            &config,
        )
        .await;
        drop(update_tx);
        let mut told = Vec::new();
        while let Some(update) = update_rx.recv().await {
            told.push(update.publisher);
        }
        told
    }

    /// A name learned from a peer's Sync Data is what its publications are
    /// fetched by: one under `/localhost` or `/localhop` would command this
    /// host's management, so it is not taken in.
    #[tokio::test]
    async fn a_name_under_localhost_is_not_learned() {
        let names = [
            "/localhost/nfd/rib/register/x",
            "/localhop/nfd/rib/register/x",
            "/peer/a",
        ];
        assert_eq!(learned("/test/psync", &names).await, ["/peer/a"]);
    }

    /// NLSR's group and its LSAs are under `/localhop/<network>/nlsr`: they
    /// are learned there, and management's names still are not.
    #[tokio::test]
    async fn an_nlsr_group_learns_its_lsas() {
        let lsa = "/localhop/ndn/nlsr/LSA/r1/NAME";
        let names = [lsa, "/localhop/nfd/rib/register/x"];
        assert_eq!(learned("/localhop/ndn/nlsr/sync", &names).await, [lsa]);
    }

    /// With `confirm_learned`, a number a peer invents hides no genuine one
    /// and is not offered on; what the caller publishes is in the set.
    #[tokio::test]
    async fn a_learned_number_counts_once_confirmed() {
        let config = PSyncConfig {
            confirm_learned: true,
            ..PSyncConfig::default()
        };
        let mut pb = ProducerBase::new(config.ibf_count);
        let (update_tx, mut updates) = mpsc::channel(8);
        let (send, _sent) = mpsc::channel(8);
        let (group, router): (Name, Name) = ("/g".parse().unwrap(), "/r".parse().unwrap());
        let mut seen = Vec::new();
        for seq in [u64::MAX, 5, 5, 5] {
            let names = [append_seq(&router, seq)];
            let (mut pending, mut store) = (BTreeMap::new(), BTreeMap::new());
            apply_learned(
                &group,
                &mut pb,
                &names,
                &update_tx,
                &mut pending,
                &send,
                &mut store,
                &config,
            )
            .await;
            seen.push(updates.try_recv().map(|u| u.high_seq).ok());
            if seen.len() == 3 {
                assert!(pb.state_names().is_empty(), "nothing is confirmed yet");
                pb.apply(&names[0], None);
            }
        }
        assert_eq!(seen, [Some(u64::MAX), Some(5), Some(5), None]);
        assert_eq!(pb.state_names(), [append_seq(&router, 5)]);
    }

    /// A peer that takes in whatever it learns (the reference's does) can be
    /// filled with invented names until the difference decodes no more, and
    /// then counts more than a node that confirms them ever will. It is still
    /// told what that node has.
    #[tokio::test]
    async fn a_peer_full_of_invented_names_still_learns_ours() {
        let config = PSyncConfig {
            confirm_learned: true,
            ..PSyncConfig::default()
        };
        let (group, ours): (Name, Name) = ("/g".parse().unwrap(), "/r/ours".parse().unwrap());
        let mut pb = ProducerBase::new(config.ibf_count);
        pb.apply(&append_seq(&ours, 1), None);
        let mut peer = ProducerBase::new(config.ibf_count);
        for i in 0..500 {
            let invented: Name = format!("/r/{i}").parse().unwrap();
            peer.apply(&append_seq(&invented, 9), None);
        }
        assert!(pb.reconcile(&peer.build_ibf()).is_none(), "undecodable");
        let (send, mut sent) = mpsc::channel(8);
        send_sync_interest(&group, &peer, &send).await;
        let asked = sent.recv().await.unwrap();
        let (reply, answer) = oneshot::channel();
        handle_sync_interest(
            &group,
            &asked,
            &config,
            &pb,
            &mut BTreeMap::new(),
            &send,
            &mut BTreeMap::new(),
            Some(reply),
        )
        .await;
        let data = ndn_packet::Data::decode(answer.await.unwrap()).unwrap();
        let names = parse_psync_payload(data.content().unwrap()).unwrap();
        assert_eq!(names, [append_seq(&ours, 1)]);
    }

    /// A group's task with what goes to and comes from its network.
    fn joined() -> (
        SyncHandle,
        mpsc::Receiver<Bytes>,
        mpsc::Sender<PSyncInbound>,
    ) {
        let (out_tx, out) = mpsc::channel(4096);
        let (net, in_rx) = mpsc::channel(16);
        let config = PSyncConfig::default();
        let handle = join_psync_group("/g".parse().unwrap(), out_tx, in_rx, config);
        (handle, out, net)
    }

    /// The head of a reply that says it has `last + 1` segments.
    fn head(version: u64, last: u64) -> PSyncInbound {
        let name: Name = "/g/ibf/1".parse().unwrap();
        DataBuilder::new(name.append_version(version).append_segment(0), b"x")
            .final_block_id_typed_seg(last)
            .sign_digest_sha256()
            .into()
    }

    /// How many segments were asked for of `out` so far.
    fn segments_asked(out: &mut mpsc::Receiver<Bytes>) -> usize {
        std::iter::from_fn(|| out.try_recv().ok())
            .filter_map(|wire| ndn_packet::Interest::decode(wire).ok())
            .filter(|i| i.name.components().last().unwrap().as_segment().is_some())
            .count()
    }

    /// What a head says is anybody's to say: it has us ask for no more than a
    /// state can take, nor go on once a segment does not come, nor for
    /// several replies at once.
    #[tokio::test(start_paused = true)]
    async fn a_forged_head_does_not_have_us_flood() {
        let (_group, mut out, net) = joined();
        net.send(head(1, 1 << 20)).await.unwrap();
        rt::sleep(Duration::from_secs(20)).await;
        assert_eq!(segments_asked(&mut out), 0, "no state is that large");

        for version in 2..10 {
            net.send(head(version, 40)).await.unwrap();
        }
        rt::sleep(Duration::from_secs(60)).await;
        let asked = segments_asked(&mut out);
        assert!((1..=16).contains(&asked), "asked for {asked} segments");

        // The next one is fetched.
        net.send(head(10, 3)).await.unwrap();
        rt::sleep(Duration::from_secs(1)).await;
        assert_eq!(segments_asked(&mut out), 3);
    }

    /// The whole state of a network of 250 routers, as the reference sends it
    /// (compressed or not, 4400 octets a segment), is far below what is
    /// fetched and inflated at most.
    #[test]
    fn a_large_networks_state_is_well_within_the_caps() {
        let names: Vec<Name> = (0..250u64)
            .flat_map(|i| {
                let router = hash_name(&format!("/{i}").parse().unwrap());
                ["NAME", "ADJACENCY"].map(|lsa| {
                    let name =
                        format!("/localhop/ndn/nlsr/LSA/site{i}/%C1.Router/{router:x}/{lsa}");
                    append_seq(&name.parse().unwrap(), 1000 + i)
                })
            })
            .collect();
        let plain: usize = names.iter().map(|n| n.encode_to_tlv().len()).sum();
        let sent = build_psync_content(&names).len();
        println!("{} names: {plain} octets, {sent} compressed", names.len());
        assert!(plain.div_ceil(4400) as u64 * 5 < MAX_STATE_SEGMENTS);
        assert!(plain * 5 < MAX_INFLATED);
    }

    /// The group asks for news once an interval, whatever arrives meanwhile.
    #[tokio::test(start_paused = true)]
    async fn incoming_packets_do_not_silence_the_group() {
        let (_group, mut out, net) = joined();
        for _ in 0..50 {
            let noise = InterestBuilder::new("/g/noise".parse::<Name>().unwrap());
            net.send(noise.build().into()).await.unwrap();
            rt::sleep(Duration::from_millis(200)).await;
        }
        let asked = std::iter::from_fn(|| out.try_recv().ok()).count();
        assert!((8..=11).contains(&asked), "{asked} Sync Interests in 10 s");
    }

    /// A few kilobytes can inflate to gigabytes.
    #[test]
    fn inflating_stops_at_what_a_state_can_take() {
        let state = vec![7u8; MAX_INFLATED];
        assert_eq!(zlib_decompress(&zlib_compress(&state)), Some(state));
        let bomb = vec![7u8; MAX_INFLATED + 1];
        assert_eq!(zlib_decompress(&zlib_compress(&bomb)), None);
    }

    /// Names never confirmed fill the caller's channel in every pass, and
    /// with it every place, were they always offered in the same order.
    #[tokio::test]
    async fn invented_names_do_not_always_come_first() {
        let config = PSyncConfig {
            confirm_learned: true,
            ..PSyncConfig::default()
        };
        let mut pb = ProducerBase::new(config.ibf_count);
        let (send, _sent) = mpsc::channel(8);
        let named = |i| append_seq(&format!("/r/{i}").parse().unwrap(), 1);
        let mut names: Vec<Name> = (0..400).map(named).collect();
        let genuine: Name = "/r/genuine".parse().unwrap();
        names.push(append_seq(&genuine, 1));
        let mut offered = false;
        for _ in 0..200 {
            let (update_tx, mut updates) = mpsc::channel(100);
            apply_learned(
                &"/g".parse().unwrap(),
                &mut pb,
                &names,
                &update_tx,
                &mut BTreeMap::new(),
                &send,
                &mut BTreeMap::new(),
                &config,
            )
            .await;
            offered |= std::iter::from_fn(|| updates.try_recv().ok())
                .any(|u| u.publisher == genuine.to_string());
        }
        assert!(offered);
    }

    /// The count of publications is a sum of numbers peers name.
    #[test]
    fn the_cumulative_count_does_not_overflow() {
        let mut pb = ProducerBase::new(80);
        for prefix in ["/a", "/b"] {
            let name = append_seq(&prefix.parse().unwrap(), u64::MAX);
            assert!(pb.apply(&name, None).is_some());
        }
        assert_eq!(pb.num_own_elements, u64::MAX);
    }

    #[tokio::test]
    async fn join_and_leave() {
        let (send_tx, _send_rx) = mpsc::channel(16);
        let (_recv_tx, recv_rx) = mpsc::channel(16);

        let group: Name = "/test/psync".parse().unwrap();
        let handle = join_psync_group(group, send_tx, recv_rx, PSyncConfig::default());
        handle.leave();
    }

    // ---- ProducerBase: bounded set (#1) + relay (#4) -------------------

    #[test]
    fn producer_base_set_is_bounded_per_prefix() {
        // 100 publications under one prefix ⇒ the IBLT holds exactly one
        // element (the latest), not 100 — the fix for the "eventual brick".
        let mut pb = ProducerBase::new(80);
        let prefix: Name = "/ndn/nlsr/routerA/NAME".parse().unwrap();
        for seq in 1..=100u64 {
            pb.apply(&append_seq(&prefix, seq), None);
        }
        assert_eq!(
            pb.node.len(),
            1,
            "bounded set holds only the latest version"
        );
        assert_eq!(
            pb.num_own_elements, 100,
            "cumulative count tracks every bump"
        );
        assert!(pb.name2hash.contains_key(&append_seq(&prefix, 100)));
        assert!(
            !pb.name2hash.contains_key(&append_seq(&prefix, 99)),
            "old version must be erased"
        );
    }

    #[test]
    fn producer_base_rejects_stale_and_duplicate() {
        let mut pb = ProducerBase::new(80);
        let p: Name = "/a/b".parse().unwrap();
        assert!(pb.apply(&append_seq(&p, 5), None).is_some());
        assert!(
            pb.apply(&append_seq(&p, 3), None).is_none(),
            "older rejected"
        );
        assert!(
            pb.apply(&append_seq(&p, 5), None).is_none(),
            "same rejected"
        );
        let (_, low, high) = pb.apply(&append_seq(&p, 9), None).unwrap();
        assert_eq!((low, high), (6, 9), "range = oldStored+1 ..= new");
    }

    #[test]
    fn learned_names_are_relay_capable() {
        // A node that LEARNS a name (never published it) can still offer it
        // on reconcile — transitive propagation (#4).
        let mut learner = ProducerBase::new(80);
        let name = append_seq(&"/peer/x".parse().unwrap(), 7);
        learner.apply(&name, None); // learned from a peer's Sync Data
        let empty = ProducerBase::new(80);
        let (we_have, _) = learner.reconcile(&empty.build_ibf()).expect("decode");
        assert_eq!(
            learner.names_for_hashes(&we_have),
            vec![name],
            "learned name must be offerable"
        );
    }

    #[test]
    fn unversioned_name_inserted_once() {
        let mut pb = ProducerBase::new(80);
        let n: Name = "/plain/name".parse().unwrap();
        assert!(pb.apply(&n, None).is_some());
        assert!(
            pb.apply(&n, None).is_none(),
            "duplicate plain name is a no-op"
        );
        assert_eq!(pb.node.len(), 1);
    }

    /// What a producer offers, and in what order, depends on its set alone: not on the order
    /// names were learned in, and not on a per-process hash seed. (The order of names in a Sync
    /// Data is on the wire, and so is what a seeded fault layer meets first.)
    #[test]
    fn offered_names_do_not_depend_on_insertion_order_or_hash_seed() {
        let names: Vec<Name> = (0..24u64)
            .map(|i| append_seq(&format!("/peer/{i}/NAME").parse().unwrap(), 1 + i))
            .collect();
        let mut forward = ProducerBase::new(80);
        let mut backward = ProducerBase::new(80);
        for n in &names {
            forward.apply(n, None);
        }
        for n in names.iter().rev() {
            backward.apply(n, None);
        }
        let empty = ProducerBase::new(80).build_ibf();
        let (we_have, _) = forward.reconcile(&empty).expect("decodes");
        let (we_have_too, _) = backward.reconcile(&empty).expect("decodes");
        assert_eq!(forward.names_for_hashes(&we_have).len(), names.len());
        assert_eq!(
            forward.names_for_hashes(&we_have),
            backward.names_for_hashes(&we_have_too),
            "the names a reconcile offers are in one order"
        );
        assert_eq!(
            forward.state_names(),
            backward.state_names(),
            "the whole set is offered in one order"
        );
    }

    /// Held Sync Interests satisfied by one publication are answered in the order of their
    /// names, not in the order a hash table happens to hold them.
    #[tokio::test]
    async fn held_interests_are_answered_in_name_order() {
        let mut pb = ProducerBase::new(80);
        pb.apply(&append_seq(&"/peer/x/NAME".parse().unwrap(), 3), None);
        let held: Vec<Name> = ["e", "b", "d", "a", "c", "g", "f"]
            .iter()
            .map(|c| format!("/g/sync/{c}").parse().unwrap())
            .collect();
        let peer_ibf = ProducerBase::new(80).build_ibf();
        // The map's type is `satisfy_pending`'s parameter's.
        let mut pending = held
            .iter()
            .map(|name| {
                (
                    name.clone(),
                    PendingEntry {
                        peer_ibf: peer_ibf.clone(),
                        expires_at: Instant::now() + PENDING_LIFETIME,
                    },
                )
            })
            .collect();
        let (send, mut sent) = mpsc::channel(64);
        let mut seg_store = Default::default();
        satisfy_pending(
            &mut pending,
            &pb,
            &send,
            &mut seg_store,
            &PSyncConfig::default(),
        )
        .await;
        let mut answered = Vec::new();
        while let Ok(wire) = sent.try_recv() {
            let data = ndn_packet::Data::decode(wire).expect("Sync Data");
            answered.push(
                held.iter()
                    .find(|h| data.name.has_prefix(h))
                    .expect("answers a held Interest")
                    .clone(),
            );
        }
        let mut in_order = held.clone();
        in_order.sort();
        assert_eq!(answered, in_order);
    }

    #[test]
    fn parse_prefix_seq_roundtrips() {
        let p: Name = "/ndn/nlsr/routerA/NAME".parse().unwrap();
        let n = append_seq(&p, 42);
        let (prefix, seq) = parse_prefix_seq(&n).expect("has trailing seq");
        assert_eq!(prefix, p);
        assert_eq!(seq, 42);
        // A tail whose width isn't a legal NNI (1/2/4/8 bytes) ⇒ not a
        // seq (3-byte "xyz"). ndn-cxx `appendNumber` only emits those
        // widths, so NLSR/C++ versioned tails always parse.
        assert!(parse_prefix_seq(&"/a/b/xyz".parse::<Name>().unwrap()).is_none());
    }

    // ---- 2-node end-to-end: publish → reconcile → learn ----------------

    #[tokio::test]
    async fn two_nodes_converge_and_stay_bounded() {
        let group: Name = "/test/psync".parse().unwrap();
        let cfg = PSyncConfig {
            sync_interval: Duration::from_millis(40),
            jitter_ms: 0,
            ..Default::default()
        };

        let (a_out_tx, mut a_out_rx) = mpsc::channel::<Bytes>(256);
        let (a_in_tx, a_in_rx) = mpsc::channel::<PSyncInbound>(256);
        let (b_out_tx, mut b_out_rx) = mpsc::channel::<Bytes>(256);
        let (b_in_tx, b_in_rx) = mpsc::channel::<PSyncInbound>(256);

        // Broker: A.out → B.in, B.out → A.in.
        let a_in_for_b = a_in_tx.clone();
        tokio::spawn(async move {
            while let Some(p) = b_out_rx.recv().await {
                let _ = a_in_for_b.send(p.into()).await;
            }
        });
        let b_in_for_a = b_in_tx.clone();
        tokio::spawn(async move {
            while let Some(p) = a_out_rx.recv().await {
                let _ = b_in_for_a.send(p.into()).await;
            }
        });

        let a = join_psync_group(group.clone(), a_out_tx, a_in_rx, cfg.clone());
        let mut b = join_psync_group(group.clone(), b_out_tx, b_in_rx, cfg);

        // A publishes /p under prefix many times (versioned); B must learn
        // the latest, and A's set must stay bounded.
        let prefix: Name = "/test/psync/p".parse().unwrap();
        for seq in 1..=20u64 {
            a.publish(append_seq(&prefix, seq)).await.expect("publish");
            tokio::time::sleep(Duration::from_millis(3)).await;
        }

        // B receives at least one SyncUpdate naming /p (the latest version).
        let update = tokio::time::timeout(Duration::from_secs(5), b.recv())
            .await
            .expect("timed out")
            .expect("update");
        assert!(
            update.name.has_prefix(&prefix),
            "B should learn a /test/psync/p version, got {}",
            update.name
        );
    }

    #[test]
    fn ibf_cell_encoding_is_big_endian() {
        let mut ibf = Ibf::from_expected(10);
        let key: u32 = 0x5C5BF267;
        ibf.insert(key);

        let cells = ibf.raw_cells();
        let non_zero: Vec<_> = cells.iter().filter(|(c, _, _)| *c != 0).collect();
        assert_eq!(
            non_zero.len(),
            3,
            "one insert touches exactly N_HASH=3 cells"
        );
        for (count, key_sum, _key_check) in &non_zero {
            assert_eq!(*count, 1);
            assert_eq!(*key_sum, key, "keySum must equal the inserted key");
        }
    }

    #[test]
    fn sync_data_names_roundtrip() {
        let group: Name = "/test/sync".parse().unwrap();
        let names: Vec<Name> = vec![
            "/ndn/nlsr/LSA/routerA/NAME".parse().unwrap(),
            "/ndn/nlsr/LSA/routerB/ADJACENCY".parse().unwrap(),
        ];

        let encoded = encode_sync_data_names(&group, &names);
        let decoded = parse_sync_data_names(&encoded).expect("decode must succeed");

        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].to_string(), "/ndn/nlsr/LSA/routerA/NAME");
        assert_eq!(decoded[1].to_string(), "/ndn/nlsr/LSA/routerB/ADJACENCY");
    }

    #[test]
    fn segment_sync_data_splits_and_reassembles() {
        let interest: Name = "/test/sync/ibf".parse().unwrap();
        let names: Vec<Name> = (0..40)
            .map(|i| {
                format!("/ndn/site/router{i:03}/LSA/adjacency")
                    .parse()
                    .unwrap()
            })
            .collect();

        // A tiny segment cap forces a multi-segment reply.
        let segs = segment_sync_data(&interest, &names, 32);
        assert!(segs.len() > 1, "40 names @ 32B must span >1 segment");

        // Every segment shares one base (…/v=<version>) and carries the same
        // FinalBlockId = last segment index.
        let last = (segs.len() - 1) as u64;
        for (i, (name, wire)) in segs.iter().enumerate() {
            assert_eq!(*name, strip_segment(name).append_segment(i as u64));
            let d = ndn_packet::Data::decode(wire.clone()).unwrap();
            assert_eq!(crate::transfer::final_block_segment(&d), Some(last));
        }

        // Reassemble exactly as the consumer does: concatenate segment
        // contents in order, then parse the PSyncContent.
        let mut full = Vec::new();
        for (_, wire) in &segs {
            let d = ndn_packet::Data::decode(wire.clone()).unwrap();
            full.extend_from_slice(d.content().unwrap());
        }
        let decoded = parse_psync_payload(&Bytes::from(full)).expect("reassemble");
        assert_eq!(decoded, names);
    }

    #[tokio::test]
    async fn two_nodes_converge_over_segmented_state() {
        let group: Name = "/test/psync".parse().unwrap();
        // Force segmentation: a handful of names already exceed 24 bytes.
        let cfg = PSyncConfig {
            sync_interval: Duration::from_millis(40),
            jitter_ms: 0,
            max_segment_size: 24,
            ..Default::default()
        };

        let (a_out_tx, mut a_out_rx) = mpsc::channel::<Bytes>(256);
        let (a_in_tx, a_in_rx) = mpsc::channel::<PSyncInbound>(256);
        let (b_out_tx, mut b_out_rx) = mpsc::channel::<Bytes>(256);
        let (b_in_tx, b_in_rx) = mpsc::channel::<PSyncInbound>(256);

        let a_in_for_b = a_in_tx.clone();
        tokio::spawn(async move {
            while let Some(p) = b_out_rx.recv().await {
                let _ = a_in_for_b.send(p.into()).await;
            }
        });
        let b_in_for_a = b_in_tx.clone();
        tokio::spawn(async move {
            while let Some(p) = a_out_rx.recv().await {
                let _ = b_in_for_a.send(p.into()).await;
            }
        });

        let a = join_psync_group(group.clone(), a_out_tx, a_in_rx, cfg.clone());
        let mut b = join_psync_group(group.clone(), b_out_tx, b_in_rx, cfg);

        // A publishes many distinct prefixes so one reply spans many segments.
        for i in 0..12u64 {
            let prefix: Name = format!("/test/psync/router{i:02}/lsa").parse().unwrap();
            a.publish(append_seq(&prefix, 1)).await.expect("publish");
        }

        // B must learn a name through the segment fetch + reassembly path.
        let update = tokio::time::timeout(Duration::from_secs(8), b.recv())
            .await
            .expect("timed out waiting for segmented convergence")
            .expect("update");
        assert!(
            update.name.has_prefix(&group),
            "B should learn a /test/psync/* name via reassembly, got {}",
            update.name
        );
    }
}

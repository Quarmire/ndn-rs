//! NDNLPv2 per-hop reliability. Synchronous state machine; methods return
//! wire-ready packets and callers handle I/O.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;

use bytes::Bytes;
use ndn_runtime::Now;
use web_time::Instant;

use ndn_packet::fragment::FRAG_OVERHEAD;
use ndn_packet::lp::{encode_lp_acks, encode_lp_reliable, extract_acks};

const MAX_PIGGYBACKED_ACKS: usize = 16;
/// LpPacket TLV header of a standalone Ack packet: 1-byte type (0x64) plus a
/// length of up to 3 bytes (any MTU this crate frames to is < 65536).
const ACK_PACKET_OVERHEAD: usize = 4;

/// Encoded size of one Ack TLV: 3-byte type (0x0344), 1-byte length, and the
/// minimal NonNegativeInteger (`encode_lp_acks`/`encode_lp_reliable`).
fn ack_tlv_len(tx_seq: u64) -> usize {
    let value = match tx_seq {
        0..=0xFF => 1,
        0x100..=0xFFFF => 2,
        0x1_0000..=0xFFFF_FFFF => 4,
        _ => 8,
    };
    4 + value
}

const DEFAULT_MAX_RETRIES: u8 = 1;
/// Cap retransmits per tick so retx bursts don't starve new packets.
const MAX_RETX_PER_TICK: usize = 8;
/// Cap unacked map to bound lingering retx after high-throughput flows end.
const MAX_UNACKED: usize = 256;
/// Acks for greater TxSequences after which an unacked frame is declared lost
/// without waiting for its RTO. NFD's `LpReliability::Options::
/// seqNumLossThreshold`, same default of 3 (the 3-duplicate-ack analogue).
const SEQ_NUM_LOSS_THRESHOLD: u32 = 3;

const RFC6298_INITIAL_RTO_US: u64 = 1_000_000;
const RFC6298_MIN_RTO_US: u64 = 200_000;
const RFC6298_MAX_RTO_US: u64 = 4_000_000;
const RFC6298_GRANULARITY_US: u64 = 100_000;
const RFC6298_ALPHA: f64 = 0.125;
const RFC6298_BETA: f64 = 0.25;

const QUIC_INITIAL_RTO_US: u64 = 333_000;
const QUIC_MIN_RTO_US: u64 = 1_000;
const QUIC_MAX_RTO_US: u64 = 4_000_000;
const QUIC_GRANULARITY_US: u64 = 1_000;

/// The system clock: what [`LpReliability`] and the congestion-marking feature
/// read until the engine wires the face to its runtime (`set_clock`).
/// Production runtimes read this same clock, so there the swap changes nothing.
struct WallClock;

impl Now for WallClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

pub(crate) fn wall_clock() -> Arc<dyn Now> {
    Arc::new(WallClock)
}

/// RTO computation strategy.
///
/// `Rfc6298`: EWMA + Karn's algorithm, conservative default.
/// `Quic` (RFC 9002): lower initial RTO, tighter granularity.
/// `MinRtt`: minimum observed RTT + margin; aggressive, stable links only.
/// `Fixed`: constant timeout, for known-latency local faces.
#[derive(Debug, Clone, Default)]
pub enum RtoStrategy {
    #[default]
    Rfc6298,
    Quic,
    MinRtt {
        margin_us: u64,
    },
    Fixed {
        rto_us: u64,
    },
}

/// Per-face reliability configuration. Presets: `default()` (RFC 6298),
/// `local()`, `ethernet()`, `wifi()`.
#[derive(Debug, Clone)]
pub struct ReliabilityConfig {
    pub rto_strategy: RtoStrategy,
    pub max_retries: u8,
    pub max_unacked: usize,
    pub max_retx_per_tick: usize,
}

impl Default for ReliabilityConfig {
    fn default() -> Self {
        Self {
            rto_strategy: RtoStrategy::Rfc6298,
            max_retries: DEFAULT_MAX_RETRIES,
            max_unacked: MAX_UNACKED,
            max_retx_per_tick: MAX_RETX_PER_TICK,
        }
    }
}

impl ReliabilityConfig {
    pub fn local() -> Self {
        Self {
            rto_strategy: RtoStrategy::Fixed { rto_us: 1_000 },
            max_retries: 0,
            max_unacked: 64,
            max_retx_per_tick: 4,
        }
    }

    pub fn ethernet() -> Self {
        Self {
            rto_strategy: RtoStrategy::Quic,
            max_retries: 1,
            max_unacked: 256,
            max_retx_per_tick: 8,
        }
    }

    /// Local Wi-Fi mesh: retry hard, and recover FAST.
    ///
    /// `Rfc6298` is wrong for this link. Its 100 ms granularity floor plus a
    /// 200 ms RTO minimum are WAN-TCP numbers; a local mesh runs ~1-2 ms RTT,
    /// so the RTO pins at the 200 ms floor — measured on the fleet as exactly
    /// `rto=200000µs`, i.e. the clamp binding, not an estimate. Because a
    /// predictive stream delivers in cursor order, every recovery
    /// head-of-line-blocks the frames behind it for that full 200 ms, and the
    /// backlog then arrives as a burst which a latest-wins consumer collapses
    /// to a single frame. `Quic` uses a 1 ms granularity and 1 ms floor, so the
    /// same link computes ~5-10 ms from srtt + 4*rttvar — the estimator still
    /// governs, it is simply no longer clamped 100x above the true RTT.
    pub fn wifi() -> Self {
        Self {
            rto_strategy: RtoStrategy::Rfc6298,
            max_retries: 3,
            max_unacked: 512,
            max_retx_per_tick: 16,
        }
    }
}

/// The network packet a multi-fragment group carries, kept while any of its
/// fragments is unacknowledged so a retransmission can cut it again for a
/// smaller frame limit ([`LpReliability::reframe`]).
struct Group {
    /// TxSequence of the first fragment; fragment `i` has `first_tx + i`.
    first_tx: u64,
    count: u64,
    /// The whole network packet, as handed to `on_send`.
    packet: Bytes,
}

/// What a due retransmission sends.
enum Resend {
    /// The frame as it was built.
    Wire(Bytes),
    /// The frame is over the transport's limit now: its packet is cut again.
    Reframe,
    /// Retried `max_retries` times already.
    GiveUp,
}

struct UnackedEntry {
    wire: Bytes,
    /// The group this frame is one fragment of; `None` for a packet that
    /// went out whole (its payload is read back out of `wire`).
    group: Option<Arc<Group>>,
    first_sent: Instant,
    last_sent: Instant,
    retx_count: u8,
    is_retx: bool,
    /// Acks seen for TxSequences greater than this entry's. At
    /// `SEQ_NUM_LOSS_THRESHOLD` the frame is declared lost immediately rather
    /// than waiting out its RTO (NFD's `UnackedFrag::nGreaterSeqAcks`).
    n_greater_seq_acks: u32,
    /// Lowest TxSequence whose Ack counts toward `n_greater_seq_acks`: the
    /// first TxSequence assigned AFTER this copy went out.
    ///
    /// Retransmission reuses the frame's TxSequence (see [`LpReliability::on_receive`]),
    /// so without this floor the Acks for every frame sent between the
    /// original and the retransmission -- still in flight when the
    /// retransmission leaves -- would count against the new copy and condemn
    /// it again before it could possibly have been acked. NFD gets the same
    /// effect by re-stamping a fresh TxSequence on each retransmission.
    evidence_floor: u64,
}

/// Per-face NDNLPv2 reliability state.
pub struct LpReliability {
    /// Network-packet Sequence (LP TLV 0x51); shared across all fragments
    /// of one packet, incremented per network-layer packet.
    next_seq: u64,
    /// Per-LP TxSequence (LP TLV 0x0348); assigned per LP transmission;
    /// receiver Acks reference these.
    next_tx_seq: u64,
    /// Keyed by TxSequence.
    /// Unacknowledged frames, keyed by TxSequence.
    ///
    /// ORDERED on purpose. `check_retransmit` retransmits at most
    /// `max_retx_per_tick` frames per tick, so the iteration order decides WHICH
    /// losses get repaired first when there is a backlog. NFD walks an ordered
    /// `std::map` and so repairs oldest-first; a HashMap here picked an
    /// arbitrary subset each tick, letting an individual lost fragment be
    /// skipped tick after tick. That does not cost much aggregate throughput --
    /// the same number of frames are retransmitted either way -- but it puts a
    /// long tail on per-frame recovery latency, which is what a video consumer
    /// sees as a stall. Ordering also makes the `max_unacked` eviction below
    /// O(log n) instead of an O(n) `keys().min()` scan.
    unacked: BTreeMap<u64, UnackedEntry>,
    pending_acks: VecDeque<u64>,
    srtt_us: f64,
    rttvar_us: f64,
    rto_us: u64,
    min_rtt_us: u64,
    mtu: usize,
    max_retries: u8,
    max_unacked: usize,
    max_retx_per_tick: usize,
    rto_strategy: RtoStrategy,
    /// Frames abandoned after `max_retries` retransmissions without an Ack.
    /// Each one is a packet the peer can never reassemble: if it was a
    /// fragment, its whole group is dead and every sibling already sent is
    /// wasted airtime.
    rto_expirations: u64,
    /// TxSequences that ack ordering has declared lost, awaiting
    /// [`Self::take_fast_retransmits`].
    fast_retx_candidates: Vec<u64>,
    /// Count of frames resent by the fast-retransmit path.
    fast_retx: u64,
    /// Frames evicted from `unacked` by the `max_unacked` cap before they
    /// were Acked or retried to exhaustion — silent, unrecoverable loss.
    unacked_evictions: u64,
    /// TxSequences seen recently, for duplicate-frame suppression, with the
    /// time each was last seen. Aged out after two RTOs (see `on_receive`) —
    /// long enough to cover the peer's retransmission, short enough to stay
    /// small.
    recent_recv: HashMap<u64, Instant>,
    /// `recent_recv` keys in arrival order, so ageing is O(expired).
    recent_recv_order: VecDeque<u64>,
    /// Inbound frames dropped as duplicates (a peer retransmission whose
    /// original already arrived).
    duplicate_frames: u64,
    /// Ack entries handed to the wire (piggybacked on a data frame or flushed
    /// as a standalone Ack). Compare against the PEER's `acks_received`: each
    /// batch rides ONE frame, so losing that frame loses up to
    /// `MAX_PIGGYBACKED_ACKS` acks at once, and the sender then sees only the
    /// later batch and condemns everything below it.
    acks_sent: u64,
    /// Ack entries extracted from inbound frames.
    acks_received: u64,
    /// Time source for send stamps, RTT samples, RTO expiry and the duplicate
    /// window. The engine wires every face to its `Runtime` clock (see
    /// [`Self::set_clock`]). Read from the host clock instead, a simulated link
    /// sampled RTTs of host scheduling rather than of the modelled link, and
    /// retransmission and give-up depended on how fast the simulator ran:
    /// the engine's retx tick fires on virtual time, but "has this frame's RTO
    /// elapsed?" was answered in wall time.
    clock: Arc<dyn Now>,
}

fn initial_rto_for(strategy: &RtoStrategy) -> u64 {
    match strategy {
        RtoStrategy::Rfc6298 => RFC6298_INITIAL_RTO_US,
        RtoStrategy::Quic => QUIC_INITIAL_RTO_US,
        RtoStrategy::MinRtt { margin_us } => *margin_us,
        RtoStrategy::Fixed { rto_us } => *rto_us,
    }
}

impl LpReliability {
    pub fn new(mtu: usize) -> Self {
        Self::from_config(mtu, ReliabilityConfig::default())
    }

    pub fn from_config(mtu: usize, config: ReliabilityConfig) -> Self {
        let initial_rto = initial_rto_for(&config.rto_strategy);
        Self {
            next_seq: 0,
            next_tx_seq: 0,
            unacked: BTreeMap::new(),
            pending_acks: VecDeque::new(),
            srtt_us: 0.0,
            rttvar_us: 0.0,
            rto_us: initial_rto,
            min_rtt_us: u64::MAX,
            mtu,
            max_retries: config.max_retries,
            max_unacked: config.max_unacked,
            max_retx_per_tick: config.max_retx_per_tick,
            rto_strategy: config.rto_strategy,
            rto_expirations: 0,
            fast_retx_candidates: Vec::new(),
            fast_retx: 0,
            unacked_evictions: 0,
            recent_recv: HashMap::new(),
            recent_recv_order: VecDeque::new(),
            duplicate_frames: 0,
            acks_sent: 0,
            acks_received: 0,
            clock: wall_clock(),
        }
    }

    pub fn apply_config(&mut self, config: ReliabilityConfig) {
        self.rto_us = initial_rto_for(&config.rto_strategy);
        self.srtt_us = 0.0;
        self.rttvar_us = 0.0;
        self.min_rtt_us = u64::MAX;
        self.max_retries = config.max_retries;
        self.max_unacked = config.max_unacked;
        self.max_retx_per_tick = config.max_retx_per_tick;
        self.rto_strategy = config.rto_strategy;
    }

    /// Read time from `clock` from now on (the engine passes its runtime).
    /// Stamps already taken on the previous clock mean nothing on the new one,
    /// so they are re-taken as "now": nothing ages across the switch.
    pub fn set_clock(&mut self, clock: Arc<dyn Now>) {
        let now = clock.now();
        for entry in self.unacked.values_mut() {
            entry.first_sent = now;
            entry.last_sent = now;
        }
        for seen in self.recent_recv.values_mut() {
            *seen = now;
        }
        self.clock = clock;
    }

    pub fn config(&self) -> ReliabilityConfig {
        ReliabilityConfig {
            rto_strategy: self.rto_strategy.clone(),
            max_retries: self.max_retries,
            max_unacked: self.max_unacked,
            max_retx_per_tick: self.max_retx_per_tick,
        }
    }

    /// Fragment if needed, assign TxSequences, piggyback pending Acks,
    /// buffer for retransmit. Returns wire-ready LpPackets.
    ///
    /// Acks ride the LAST frame, in whatever room the payload leaves under the
    /// MTU, as NFD's `LpReliability::piggyback` does: they never cost an extra
    /// fragment. Reserving room for them up front instead (as this did) splits
    /// a near-MTU packet in two whenever Acks are pending -- which, now that
    /// Acks wait for an outgoing frame instead of being flushed on receipt, is
    /// most of the time. Acks that do not fit stay queued for the next frame
    /// or the idle-Ack flush.
    pub fn on_send(&mut self, pkt: &[u8]) -> Vec<Bytes> {
        self.on_send_at(pkt, self.mtu)
    }

    /// [`Self::on_send`] with no frame over `limit` bytes: the face's
    /// fragmentation threshold, or the largest frame its transport takes
    /// right now when that is smaller (a QUIC link's datagram size follows
    /// the path and can fall below what the face was framed for).
    pub fn on_send_within(&mut self, pkt: &[u8], limit: usize) -> Vec<Bytes> {
        self.on_send_at(pkt, self.mtu.min(limit))
    }

    /// [`Self::on_send`] fragmenting to exactly `mtu` for this call, whatever
    /// the face's configured threshold: the fragment size of a transport that
    /// states its own frame size when it is asked to send.
    pub fn on_send_at(&mut self, pkt: &[u8], mtu: usize) -> Vec<Bytes> {
        let now = self.clock.now();

        let payload_cap = mtu.saturating_sub(FRAG_OVERHEAD);
        if payload_cap == 0 {
            return vec![];
        }

        let frag_count = pkt.len().div_ceil(payload_cap);
        let last_chunk = pkt.len() - payload_cap * frag_count.saturating_sub(1);
        let acks = if frag_count == 0 {
            Vec::new()
        } else {
            self.drain_acks(payload_cap - last_chunk, MAX_PIGGYBACKED_ACKS)
        };

        // Reserve a CONSECUTIVE block: NDNLPv2 Sequence increments per
        // fragment, and the receiver recovers the group key as
        // `Sequence - FragIndex` (see the engine's decode stage, and NFD's
        // LpReassembler). Emitting one Sequence for the whole packet put every
        // fragment in a DIFFERENT reassembly group -- key `net_seq - i` -- so a
        // multi-fragment packet could never complete: each fragment sat alone
        // until the 5 s timeout swept it.
        let net_seq = self.next_seq;
        self.next_seq += frag_count as u64;

        // One copy of the packet per fragmented send, shared by its fragments'
        // entries: a retransmission after the frame limit fell cuts it again.
        let group = (frag_count > 1).then(|| {
            Arc::new(Group {
                first_tx: self.next_tx_seq,
                count: frag_count as u64,
                packet: Bytes::copy_from_slice(pkt),
            })
        });

        let mut wires = Vec::with_capacity(frag_count);
        for i in 0..frag_count {
            let start = i * payload_cap;
            let end = (start + payload_cap).min(pkt.len());
            let chunk = &pkt[start..end];
            let tx_seq = self.next_tx_seq;
            self.next_tx_seq += 1;

            let frag_info = if frag_count > 1 {
                Some((net_seq + i as u64, i as u64, frag_count as u64))
            } else {
                None
            };

            let frag_acks = if i + 1 == frag_count { &acks[..] } else { &[] };
            let wire = encode_lp_reliable(chunk, tx_seq, frag_info, frag_acks);

            while self.unacked.len() >= self.max_unacked {
                if self.unacked.pop_first().is_none() {
                    break;
                }
                self.unacked_evictions += 1;
            }

            self.unacked.insert(
                tx_seq,
                UnackedEntry {
                    wire: wire.clone(),
                    group: group.clone(),
                    first_sent: now,
                    last_sent: now,
                    retx_count: 0,
                    is_retx: false,
                    n_greater_seq_acks: 0,
                    evidence_floor: tx_seq + 1,
                },
            );

            wires.push(wire);
        }

        wires
    }

    /// Lower (or raise) the fragmentation threshold for this face.
    ///
    /// Set per-FACE, not globally: a datagram transport must fragment below
    /// the path MTU so the layer under it never does (a lost IP fragment
    /// destroys the whole Data and LpReliability cannot retransmit just the
    /// missing piece), while a stream transport must NOT fragment — the kernel
    /// already segments it, and fragmenting there corrupts application framing.
    pub fn set_mtu(&mut self, mtu: usize) {
        self.mtu = mtu;
    }

    /// Consume a peer's Acks and queue an Ack for a received reliable frame.
    ///
    /// Returns `true` when this frame is a DUPLICATE — a peer retransmission
    /// whose original already arrived — and the caller must drop it without
    /// reassembling or forwarding it.
    ///
    /// Mirrors NFD `LpReliability::processIncomingPacket`, which tracks
    /// recently-received frames and returns `!isDuplicate` so
    /// `GenericLinkService::decodeFragment` can return early. Without this the
    /// duplicate travels up the pipeline, where the PIT sees an Interest whose
    /// nonce it has already recorded and misreads a link-layer retransmission
    /// as a FORWARDING LOOP — dropping it and cancelling any pending forward
    /// for that entry.
    ///
    /// Keyed on `TxSequence`, not `Sequence`: `check_retransmit` resends
    /// `entry.wire` byte-for-byte, so the TxSequence is stable across
    /// retransmissions here, and unlike `Sequence` it is present on
    /// single-fragment frames too (`on_send` omits frag fields when
    /// `frag_count == 1`). NFD must key on `Sequence` only because it
    /// re-stamps a fresh TxSequence when it retransmits.
    ///
    /// The Ack is queued BEFORE the duplicate verdict, exactly as NFD does:
    /// the peer retransmitted because it never got our Ack, so staying silent
    /// would make it retransmit again.
    pub fn on_receive(&mut self, raw: &[u8]) -> bool {
        let (tx_seq, acks) = extract_acks(raw);
        self.acks_received += acks.len() as u64;

        let mut is_duplicate = false;
        if let Some(seq) = tx_seq {
            self.pending_acks.push_back(seq);

            let now = self.clock.now();
            // Two RTOs, not one. The peer resends a frame whose Ack it lost one of
            // ITS RTOs after that copy left, on its next retransmit-pump tick (up
            // to 50 ms later), so with both ends at the same RTO (a ~ms link pins
            // both at the 200 ms floor) the copy lands just past a one-RTO window.
            // Measured on the sim fleet: 65 of 93 RTO-driven duplicates slipped
            // past it into reassembly and the PIT, and `duplicate_frames` read
            // under half the true count. NFD (`LpReliability::
            // processIncomingPacket`) keys its window on Sequence and ages it by
            // its own RTO estimate too, but tests for the duplicate BEFORE ageing
            // and resends on a per-frame RTO timer, so it misses a copy only when
            // other traffic arrived in between.
            let window = 2 * std::time::Duration::from_micros(self.rto_us);
            while let Some(&front) = self.recent_recv_order.front() {
                match self.recent_recv.get(&front) {
                    Some(&seen) if now.duration_since(seen) > window => {
                        self.recent_recv.remove(&front);
                        self.recent_recv_order.pop_front();
                    }
                    _ => break,
                }
            }
            if self.recent_recv.insert(seq, now).is_some() {
                is_duplicate = true;
                self.duplicate_frames += 1;
            } else {
                self.recent_recv_order.push_back(seq);
            }
        }

        let now = self.clock.now();
        for ack_seq in acks.into_iter().take(self.acks_per_frame()) {
            // An ack counts only when it names a frame this side still holds
            // (NFD's `LpReliability::processIncomingPacket` looks the acked
            // TxSequence up first and ignores an ack that finds nothing). One
            // for a TxSequence never sent, or sent and acked, evicted or given
            // up already, is not evidence of anything and costs one lookup:
            // it used to walk the table below it and condemn the frames there
            // (round 12, L1: three acks of `1 << 40` made every frame in
            // flight "lost" and resent).
            if ack_seq >= self.next_tx_seq {
                continue;
            }
            let Some(entry) = self.unacked.remove(&ack_seq) else {
                continue;
            };
            // Karn: only measure RTT on non-retransmitted packets.
            if !entry.is_retx {
                let rtt_us = now.duration_since(entry.first_sent).as_micros() as f64;
                self.update_rto(rtt_us);
            }

            // Fast retransmit, mirroring NFD's findLostLpPackets(): every frame
            // still unacked BELOW the acked TxSequence has had a later frame
            // arrive ahead of it. Once SEQ_NUM_LOSS_THRESHOLD such acks have
            // gone by, treat it as lost now instead of waiting out the RTO.
            //
            // This matters far more than it looks. The RFC 6298 floor is 200 ms,
            // so without it EVERY loss costs at least 200 ms to even attempt a
            // repair, while NFD repairs in roughly one RTT (single-digit ms on
            // wifi). Aggregate throughput hides this -- the same frames are
            // resent either way -- but a sequential consumer like a video stream
            // sees it directly as a stall.
            //
            // Only frames below the ack are eligible: `unacked` is ordered by
            // TxSequence, so that is the range below `ack_seq`. And only an ack
            // for a frame sent AFTER the entry's latest copy is evidence --
            // see `UnackedEntry::evidence_floor`. Counting the in-flight acks
            // of earlier frames against a retransmission turned one loss into
            // `max_retries` back-to-back resends, all but the first spurious,
            // and then a give-up for a frame the peer had received.
            //
            // The walk is bounded by the table (`max_unacked`) and each walk
            // costs the peer one frame this side holds and sent: an ack that
            // names none never gets here.
            for (&seq, entry) in self.unacked.range_mut(..ack_seq) {
                if ack_seq < entry.evidence_floor {
                    continue;
                }
                entry.n_greater_seq_acks += 1;
                if entry.n_greater_seq_acks == SEQ_NUM_LOSS_THRESHOLD {
                    self.fast_retx_candidates.push(seq);
                }
            }
        }
        is_duplicate
    }

    /// The most acks one inbound frame is read for: twice the frames this side
    /// may hold in flight. An honest peer's frame names each frame in flight
    /// once, and a few a second time (the ack of a retransmitted copy), so
    /// none of its acks lies past this; a frame stuffed with acks costs a
    /// bounded number of lookups, however large it is.
    fn acks_per_frame(&self) -> usize {
        self.max_unacked.saturating_mul(2)
    }

    /// Wires for frames that ack ordering has declared lost, ready to send now.
    ///
    /// Kept separate from [`Self::check_retransmit`] so the caller can send
    /// these from the receive path, where the Acks revealing the loss arrive,
    /// instead of waiting for the next retransmit tick. Retransmitting reuses
    /// the frame's TxSequence (see [`Self::on_receive`] on why this port keys
    /// duplicate suppression on TxSequence where NFD re-stamps it), so Karn's
    /// check still excludes these from RTT sampling via `is_retx`.
    ///
    /// `limit` is the largest frame the transport takes now: a repair held in a
    /// larger frame is cut again to it (by the private `reframe`), never sent over.
    pub fn take_fast_retransmits(&mut self, limit: usize) -> Vec<Bytes> {
        if self.fast_retx_candidates.is_empty() {
            return Vec::new();
        }
        let now = self.clock.now();
        let next_tx_seq = self.next_tx_seq;
        let candidates = std::mem::take(&mut self.fast_retx_candidates);
        let mut wires = Vec::with_capacity(candidates.len());
        for seq in candidates {
            let next = match self.unacked.get_mut(&seq) {
                // Already acked, evicted, or recut with its group between
                // detection and now.
                None => continue,
                Some(entry) if entry.retx_count >= self.max_retries => Resend::GiveUp,
                Some(entry) => {
                    entry.last_sent = now;
                    entry.retx_count += 1;
                    entry.is_retx = true;
                    entry.n_greater_seq_acks = 0;
                    entry.evidence_floor = next_tx_seq;
                    if entry.wire.len() > limit {
                        Resend::Reframe
                    } else {
                        Resend::Wire(entry.wire.clone())
                    }
                }
            };
            match next {
                Resend::GiveUp => {
                    self.unacked.remove(&seq);
                    self.rto_expirations += 1;
                }
                Resend::Wire(wire) => {
                    wires.push(wire);
                    self.fast_retx += 1;
                }
                Resend::Reframe => {
                    wires.extend(self.reframe(seq, limit));
                    self.fast_retx += 1;
                }
            }
        }
        wires
    }

    /// Frames retransmitted early because acks for later TxSequences arrived.
    pub fn acks_sent(&self) -> u64 {
        self.acks_sent
    }

    pub fn acks_received(&self) -> u64 {
        self.acks_received
    }

    /// Ack entries still queued, waiting for an outgoing frame to ride.
    pub fn acks_pending(&self) -> usize {
        self.pending_acks.len()
    }

    pub fn fast_retx(&self) -> u64 {
        self.fast_retx
    }

    /// Inbound frames dropped as peer retransmissions of an already-received
    /// frame.
    pub fn duplicate_frames(&self) -> u64 {
        self.duplicate_frames
    }

    /// How long until the first frame in flight reaches its RTO (zero: one has);
    /// `None` when none is in flight. Looks at every frame in flight.
    pub fn retransmit_in(&self) -> Option<std::time::Duration> {
        let oldest = self.unacked.values().map(|entry| entry.last_sent).min()?;
        let rto = std::time::Duration::from_micros(self.rto_us);
        Some(rto.saturating_sub(self.clock.now().duration_since(oldest)))
    }

    /// Returns wire packets due for retransmission.
    ///
    /// `limit` is the largest frame the transport takes now. A frame framed
    /// for a larger one (the path's datagram size fell since) is not resent
    /// as it is: its packet is cut again to `limit` (by the private `reframe`).
    pub fn check_retransmit(&mut self, limit: usize) -> Vec<Bytes> {
        let now = self.clock.now();
        let rto = std::time::Duration::from_micros(self.rto_us);
        let mut retx = Vec::new();
        let mut expired = Vec::new();

        for (&seq, entry) in &self.unacked {
            if now.duration_since(entry.last_sent) >= rto {
                if entry.retx_count >= self.max_retries {
                    expired.push(seq);
                } else {
                    retx.push(seq);
                }
            }
        }

        for seq in expired {
            self.unacked.remove(&seq);
            self.rto_expirations += 1;
        }

        let next_tx_seq = self.next_tx_seq;
        let mut wires = Vec::with_capacity(retx.len().min(self.max_retx_per_tick));
        for seq in retx.into_iter().take(self.max_retx_per_tick) {
            // Gone when a sibling fragment's recut took its group.
            let Some(entry) = self.unacked.get_mut(&seq) else {
                continue;
            };
            entry.last_sent = now;
            entry.retx_count += 1;
            entry.is_retx = true;
            entry.n_greater_seq_acks = 0;
            entry.evidence_floor = next_tx_seq;
            if entry.wire.len() > limit {
                wires.extend(self.reframe(seq, limit));
            } else {
                wires.push(entry.wire.clone());
            }
        }

        wires
    }

    /// Cut the packet frame `seq` belongs to again, to frames of at most
    /// `limit` bytes, for a retransmission after the frame limit fell below
    /// the size the frame was built for.
    ///
    /// A fragment cannot be split on its own (the receiver reassembles by
    /// `Sequence - FragIndex` and `FragCount`), so the whole packet goes out
    /// again as a new group with fresh Sequence and TxSequences, and the old
    /// group's frames stop being tracked: an Ack for one of them names
    /// nothing and is ignored. The new frames carry the old frame's retry
    /// count, so a packet is not retried past `max_retries` by being recut.
    /// A peer that had reassembled the old group already (only its Acks were
    /// lost) gets the packet twice; one that had not drops the old partial
    /// group at its reassembly timeout.
    ///
    /// Empty when the limit is too small to frame anything; the packet is
    /// then given up (counted in `rto_expirations`).
    fn reframe(&mut self, seq: u64, limit: usize) -> Vec<Bytes> {
        let Some(entry) = self.unacked.get(&seq) else {
            return Vec::new();
        };
        let retx_count = entry.retx_count;
        let (first, count, packet) = match &entry.group {
            Some(group) => (group.first_tx, group.count, group.packet.clone()),
            None => match ndn_packet::lp::LpPacket::decode(entry.wire.clone())
                .ok()
                .and_then(|lp| lp.fragment)
            {
                Some(packet) => (seq, 1, packet),
                None => {
                    self.unacked.remove(&seq);
                    self.rto_expirations += 1;
                    return Vec::new();
                }
            },
        };
        for old in first..first + count {
            self.unacked.remove(&old);
        }
        let start = self.next_tx_seq;
        let wires = self.on_send_at(&packet, limit);
        if wires.is_empty() {
            self.rto_expirations += 1;
        }
        let floor = self.next_tx_seq;
        for (_, entry) in self.unacked.range_mut(start..) {
            entry.is_retx = true;
            entry.retx_count = retx_count;
            entry.evidence_floor = floor;
        }
        wires
    }

    /// One standalone Ack packet carrying as many pending Acks as fit in the
    /// MTU, and in `limit`, the largest frame the transport takes now; `None`
    /// when none are pending. Anything that does not fit stays queued, so the
    /// idle-Ack pump calls this until it returns `None`.
    pub fn flush_acks(&mut self, limit: usize) -> Option<Bytes> {
        if self.pending_acks.is_empty() {
            return None;
        }
        let room = self.mtu.min(limit).saturating_sub(ACK_PACKET_OVERHEAD);
        let mut acks = self.drain_acks(room, usize::MAX);
        if acks.is_empty() {
            // An MTU too small for even one Ack: send one anyway rather than
            // leave the peer retransmitting forever.
            acks.extend(self.pending_acks.pop_front());
            self.acks_sent += 1;
        }
        Some(encode_lp_acks(&acks))
    }

    /// Dequeue pending Acks, oldest first, whose encoded Ack TLVs fit in
    /// `room` bytes, at most `max` of them.
    fn drain_acks(&mut self, room: usize, max: usize) -> Vec<u64> {
        let mut used = 0;
        let mut n = 0;
        for &ack in &self.pending_acks {
            let len = ack_tlv_len(ack);
            if n == max || used + len > room {
                break;
            }
            used += len;
            n += 1;
        }
        self.acks_sent += n as u64;
        self.pending_acks.drain(..n).collect()
    }

    pub fn unacked_count(&self) -> usize {
        self.unacked.len()
    }

    /// Frames given up on after `max_retries` (see `rto_expirations`).
    pub fn rto_expirations(&self) -> u64 {
        self.rto_expirations
    }

    /// Frames dropped from the retransmit buffer by the `max_unacked` cap.
    pub fn unacked_evictions(&self) -> u64 {
        self.unacked_evictions
    }

    pub fn rto_us(&self) -> u64 {
        self.rto_us
    }

    fn update_rto(&mut self, rtt_us: f64) {
        let rtt_int = rtt_us as u64;
        if rtt_int < self.min_rtt_us {
            self.min_rtt_us = rtt_int;
        }

        match &self.rto_strategy {
            RtoStrategy::Fixed { .. } => {}
            RtoStrategy::MinRtt { margin_us } => {
                self.rto_us = self.min_rtt_us.saturating_add(*margin_us);
            }
            RtoStrategy::Rfc6298 => {
                self.update_ewma(rtt_us, RFC6298_ALPHA, RFC6298_BETA);
                let rto = self.srtt_us + (4.0 * self.rttvar_us).max(RFC6298_GRANULARITY_US as f64);
                self.rto_us = (rto as u64).clamp(RFC6298_MIN_RTO_US, RFC6298_MAX_RTO_US);
            }
            RtoStrategy::Quic => {
                self.update_ewma(rtt_us, RFC6298_ALPHA, RFC6298_BETA);
                let rto = self.srtt_us + (4.0 * self.rttvar_us).max(QUIC_GRANULARITY_US as f64);
                self.rto_us = (rto as u64).clamp(QUIC_MIN_RTO_US, QUIC_MAX_RTO_US);
            }
        }
    }

    fn update_ewma(&mut self, rtt_us: f64, alpha: f64, beta: f64) {
        if self.srtt_us == 0.0 {
            self.srtt_us = rtt_us;
            self.rttvar_us = rtt_us / 2.0;
        } else {
            self.rttvar_us = (1.0 - beta) * self.rttvar_us + beta * (self.srtt_us - rtt_us).abs();
            self.srtt_us = (1.0 - alpha) * self.srtt_us + alpha * rtt_us;
        }
    }
}

#[cfg(test)]
mod tests {

    /// A fragmented packet emitted by `on_send` must REASSEMBLE at the
    /// receiver, using the receiver's real key derivation.
    ///
    /// The engine's decode stage recovers the group as `Sequence - FragIndex`
    /// (NDNLPv2: Sequence increments per fragment). Emitting a single Sequence
    /// for the whole packet keyed every fragment differently, so multi-fragment
    /// packets never completed — each fragment sat alone until the 5 s timeout.
    /// Single-fragment traffic took the fast path and was unaffected, which is
    /// why this presented as "video dies, telemetry is fine" on a lossy link
    /// and was invisible on a lossless one.
    #[test]
    fn fragmented_send_reassembles_at_the_receiver() {
        use ndn_packet::fragment::ReassemblyBuffer;
        use ndn_packet::lp::extract_fragment;

        let mut r = LpReliability::new(300); // small MTU -> several fragments
        let payload: Vec<u8> = (0..2000u32).map(|x| (x % 251) as u8).collect();
        let wires = r.on_send(&payload);
        assert!(wires.len() > 1, "payload must actually fragment");

        let mut rb = ReassemblyBuffer::default();
        let mut done = None;
        for w in &wires {
            let h = extract_fragment(w).expect("fragment header present");
            // exactly how the engine's decode stage keys the group
            let base = h
                .sequence
                .checked_sub(h.frag_index)
                .expect("Sequence must be >= FragIndex");
            if let Some(pkt) = rb.process(
                0,
                base,
                h.frag_index,
                h.frag_count,
                Bytes::copy_from_slice(&w[h.frag_start..h.frag_end]),
            ) {
                done = Some(pkt);
            }
        }
        let got = done.expect("fragments must reassemble into one packet");
        assert_eq!(&got[..], &payload[..], "reassembled payload must match");
    }

    use super::*;

    fn small_packet() -> Vec<u8> {
        vec![0x05, 0x03, 0xAA, 0xBB, 0xCC]
    }

    /// A peer's reliable frame with the given TxSequence.
    fn reliable_frame(tx_seq: u64) -> Bytes {
        encode_lp_reliable(&small_packet(), tx_seq, None, &[])
    }

    #[test]
    fn on_send_returns_one_fragment_for_small_packet() {
        let mut rel = LpReliability::new(1400);
        let wires = rel.on_send(&small_packet());
        assert_eq!(wires.len(), 1);
        assert_eq!(rel.unacked_count(), 1);
    }

    #[test]
    fn on_send_fragments_large_packet() {
        let mut rel = LpReliability::new(200);
        let data: Vec<u8> = (0..3000).map(|i| (i % 256) as u8).collect();
        let wires = rel.on_send(&data);
        assert!(wires.len() > 1);
        assert_eq!(rel.unacked_count(), wires.len());
    }

    #[test]
    fn on_send_assigns_consecutive_sequences() {
        let mut rel = LpReliability::new(1400);
        let w1 = rel.on_send(&small_packet());
        let w2 = rel.on_send(&small_packet());
        let (seq1, _) = extract_acks(&w1[0]);
        let (seq2, _) = extract_acks(&w2[0]);
        assert_eq!(seq1, Some(0));
        assert_eq!(seq2, Some(1));
    }

    #[test]
    fn on_receive_queues_ack() {
        let mut sender = LpReliability::new(1400);
        let mut receiver = LpReliability::new(1400);

        let wires = sender.on_send(&small_packet());
        receiver.on_receive(&wires[0]);

        let ack_pkt = receiver.flush_acks(usize::MAX);
        assert!(ack_pkt.is_some());
    }

    #[test]
    fn ack_clears_unacked() {
        let mut sender = LpReliability::new(1400);
        let mut receiver = LpReliability::new(1400);

        let wires = sender.on_send(&small_packet());
        assert_eq!(sender.unacked_count(), 1);

        receiver.on_receive(&wires[0]);
        let reply = receiver.on_send(&small_packet());

        sender.on_receive(&reply[0]);
        assert_eq!(sender.unacked_count(), 0);
    }

    fn fast_rto_config() -> ReliabilityConfig {
        ReliabilityConfig {
            rto_strategy: RtoStrategy::Fixed { rto_us: 1_000 },
            ..Default::default()
        }
    }

    #[test]
    fn retransmit_after_rto() {
        let mut rel = LpReliability::from_config(1400, fast_rto_config());

        let _wires = rel.on_send(&small_packet());
        assert_eq!(rel.unacked_count(), 1);

        std::thread::sleep(std::time::Duration::from_millis(5));

        let retx = rel.check_retransmit(usize::MAX);
        assert_eq!(retx.len(), 1);
        assert_eq!(rel.unacked_count(), 1);
    }

    /// A gap is repaired from ack ORDERING, without waiting out the RTO.
    ///
    /// The sender emits frames 0..5 and the receiver acks 1, 2, 3 -- frame 0 was
    /// lost. Three acks for greater TxSequences is NFD's
    /// `seqNumLossThreshold`, so frame 0 must become resendable immediately.
    /// The RTO here is the RFC 6298 floor (200 ms) and the test never sleeps, so
    /// nothing but fast retransmit can produce a wire.
    #[test]
    fn ack_ordering_repairs_a_gap_without_waiting_for_the_rto() {
        let mut rel = LpReliability::from_config(1400, ReliabilityConfig::default());

        let mut sent = Vec::new();
        for _ in 0..5 {
            sent.push(rel.on_send(&small_packet())[0].clone());
        }
        assert_eq!(rel.unacked_count(), 5);

        // Nothing is overdue: the RTO floor is 200 ms and no time has passed.
        assert!(
            rel.check_retransmit(usize::MAX).is_empty(),
            "precondition: the RTO path must not be what repairs this"
        );

        // Receiver got 1, 2 and 3 but never 0.
        let mut receiver = LpReliability::new(1400);
        for wire in &sent[1..4] {
            receiver.on_receive(wire);
        }
        let acks = receiver
            .flush_acks(usize::MAX)
            .expect("receiver must ack what it got");
        rel.on_receive(&acks);

        let repairs = rel.take_fast_retransmits(usize::MAX);
        let seqs: Vec<Option<u64>> = repairs.iter().map(|w| extract_acks(w).0).collect();
        assert_eq!(
            seqs,
            vec![Some(0)],
            "only the frame below the acked TxSequences is declared lost"
        );
        assert_eq!(rel.fast_retx(), 1);

        // Frame 4 was never acked either, but nothing arrived after it, so
        // there is no evidence it was lost -- it waits for its RTO.
        assert_eq!(rel.unacked_count(), 2, "frames 0 and 4 remain unacked");
    }

    /// Sends 16 frames, loses frame 0, and delivers 1..=15 with each Ack
    /// returned on its own. Returns the fast retransmissions the sender emitted
    /// while those Acks -- all for frames sent BEFORE any retransmission --
    /// were arriving.
    fn lose_frame_zero_with_a_window_in_flight(
        tx: &mut LpReliability,
        rx: &mut LpReliability,
    ) -> Vec<Bytes> {
        let sent: Vec<Bytes> = (0..16)
            .map(|_| tx.on_send(&small_packet())[0].clone())
            .collect();
        let mut repairs = Vec::new();
        for wire in &sent[1..] {
            rx.on_receive(wire);
            tx.on_receive(&rx.flush_acks(usize::MAX).unwrap());
            repairs.extend(tx.take_fast_retransmits(usize::MAX));
        }
        repairs
    }

    /// One loss costs exactly one retransmission, however many Acks for
    /// earlier frames are still in flight when it leaves.
    ///
    /// Retransmission reuses the TxSequence, so every in-flight Ack for frames
    /// 4..=15 is for a HIGHER TxSequence than the resent copy. Counting those
    /// re-condemned the copy every third Ack: one loss became `max_retries`
    /// resends, the peer dropped all but the first as duplicates, and the
    /// sender then gave up on a frame the peer had received.
    #[test]
    fn a_retransmission_is_not_condemned_by_acks_for_earlier_frames() {
        let mut tx = LpReliability::from_config(1400, ReliabilityConfig::wifi());
        let mut rx = LpReliability::new(1400);

        let repairs = lose_frame_zero_with_a_window_in_flight(&mut tx, &mut rx);
        let seqs: Vec<Option<u64>> = repairs.iter().map(|w| extract_acks(w).0).collect();
        assert_eq!(seqs, vec![Some(0)], "frame 0 is resent exactly once");

        assert!(!rx.on_receive(&repairs[0]), "the copy is not a duplicate");
        tx.on_receive(&rx.flush_acks(usize::MAX).unwrap());
        assert_eq!(rx.duplicate_frames(), 0);
        assert_eq!(
            tx.rto_expirations(),
            0,
            "a delivered frame is never given up"
        );
        assert_eq!(tx.unacked_count(), 0);
    }

    /// The evidence floor only discounts Acks for frames sent BEFORE the copy:
    /// a retransmission that is itself lost is still repaired by ack ordering
    /// once frames sent after it are acked.
    #[test]
    fn a_lost_retransmission_is_repaired_by_acks_for_later_frames() {
        let mut tx = LpReliability::from_config(1400, ReliabilityConfig::wifi());
        let mut rx = LpReliability::new(1400);

        let repairs = lose_frame_zero_with_a_window_in_flight(&mut tx, &mut rx);
        assert_eq!(repairs.len(), 1);

        // The copy is lost too; three frames sent after it get through.
        for _ in 0..3 {
            let wire = tx.on_send(&small_packet())[0].clone();
            rx.on_receive(&wire);
        }
        tx.on_receive(&rx.flush_acks(usize::MAX).unwrap());

        let again: Vec<Option<u64>> = tx
            .take_fast_retransmits(usize::MAX)
            .iter()
            .map(|w| extract_acks(w).0)
            .collect();
        assert_eq!(again, vec![Some(0)]);
    }

    /// Under a backlog, `check_retransmit` repairs the OLDEST losses first.
    ///
    /// `max_retx_per_tick` caps how many frames a tick may resend, so when more
    /// frames are overdue than the cap allows, the choice of which ones matters.
    /// NFD walks an ordered map and repairs oldest-first; an unordered map here
    /// picked an arbitrary subset each tick, so an individual lost fragment
    /// could be skipped repeatedly and recover arbitrarily late. Aggregate
    /// throughput barely moves -- the per-frame latency tail is what grows.
    #[test]
    fn retransmit_repairs_oldest_first() {
        let mut rel = LpReliability::from_config(
            1400,
            ReliabilityConfig {
                max_retx_per_tick: 3,
                ..fast_rto_config()
            },
        );

        // Ten unacked frames, TxSequence 0..10, none of them acked.
        for _ in 0..10 {
            rel.on_send(&small_packet());
        }
        assert_eq!(rel.unacked_count(), 10);

        std::thread::sleep(std::time::Duration::from_millis(5));

        let retx = rel.check_retransmit(usize::MAX);
        assert_eq!(retx.len(), 3, "the per-tick cap still applies");

        let seqs: Vec<Option<u64>> = retx.iter().map(|w| extract_acks(w).0).collect();
        assert_eq!(
            seqs,
            vec![Some(0), Some(1), Some(2)],
            "the three oldest unacked frames are the ones repaired"
        );
    }

    #[test]
    fn max_retries_drops_entry() {
        let mut rel = LpReliability::from_config(
            1400,
            ReliabilityConfig {
                max_retries: 1,
                ..fast_rto_config()
            },
        );

        let _wires = rel.on_send(&small_packet());
        std::thread::sleep(std::time::Duration::from_millis(5));

        let retx = rel.check_retransmit(usize::MAX);
        assert_eq!(retx.len(), 1);

        std::thread::sleep(std::time::Duration::from_millis(5));

        let retx = rel.check_retransmit(usize::MAX);
        assert!(retx.is_empty());
        assert_eq!(rel.unacked_count(), 0);
    }

    /// R12 L1: an ack names a frame this side holds, or it is nothing.
    ///
    /// Every ack used to walk the frames below its TxSequence and count itself as evidence
    /// that they were lost, before it was found to name any frame at all: three acks of
    /// `1 << 40` made every frame in flight "lost" and resent, and each such ack cost a
    /// walk of the table. An ack of a TxSequence never sent (>= `next_tx_seq`), or of one
    /// no longer held (acked already, evicted, given up), is dropped at once.
    #[test]
    fn an_ack_that_names_no_frame_in_flight_is_evidence_of_nothing() {
        let mut rel = LpReliability::from_config(1400, ReliabilityConfig::default());
        for _ in 0..5 {
            rel.on_send(&small_packet());
        }

        // Never sent: three of them used to declare frames 0..=4 lost.
        rel.on_receive(&encode_lp_acks(&[1 << 40, 1 << 40, 1 << 40, 5, 6, 1000]));
        assert_eq!(rel.unacked_count(), 5, "no frame was acked");
        assert!(
            rel.take_fast_retransmits(usize::MAX).is_empty(),
            "acks of TxSequences never sent declared frames lost"
        );

        // Held once, acked, then acked again and again: the repeats name nothing.
        rel.on_receive(&encode_lp_acks(&[4]));
        assert_eq!(rel.unacked_count(), 4);
        rel.on_receive(&encode_lp_acks(&[4, 4, 4, 4]));
        assert!(
            rel.take_fast_retransmits(usize::MAX).is_empty(),
            "repeats of an ack declared the frames below it lost"
        );
        assert_eq!(rel.unacked_count(), 4);
    }

    /// R12 L1: one frame is read for no more acks than frames could be in flight twice over.
    #[test]
    fn a_frame_is_read_for_a_bounded_number_of_acks() {
        let mut rel = LpReliability::from_config(
            1400,
            ReliabilityConfig {
                max_unacked: 2,
                ..ReliabilityConfig::default()
            },
        );
        rel.on_send(&small_packet());
        rel.on_send(&small_packet());

        // The cap is 2 x max_unacked = 4 acks: the two that name the frames lie past it.
        rel.on_receive(&encode_lp_acks(&[90, 91, 92, 93, 0, 1]));
        assert_eq!(
            rel.unacked_count(),
            2,
            "acks past the per-frame cap were read"
        );

        // Within the cap, an honest frame's acks all count.
        rel.on_receive(&encode_lp_acks(&[1, 0]));
        assert_eq!(rel.unacked_count(), 0);
    }

    #[test]
    fn rto_converges_with_measurements() {
        let mut rel = LpReliability::new(1400);
        assert_eq!(rel.rto_us, RFC6298_INITIAL_RTO_US);

        for _ in 0..10 {
            rel.update_rto(500.0);
        }
        assert!(rel.rto_us <= RFC6298_MIN_RTO_US + RFC6298_GRANULARITY_US);
    }

    #[test]
    fn flush_acks_returns_none_when_empty() {
        let mut rel = LpReliability::new(1400);
        assert!(rel.flush_acks(usize::MAX).is_none());
    }

    #[test]
    fn piggybacked_acks_in_outgoing_packet() {
        let mut sender = LpReliability::new(1400);
        let mut receiver = LpReliability::new(1400);

        let wires = sender.on_send(&small_packet());

        receiver.on_receive(&wires[0]);
        let reply = receiver.on_send(&small_packet());

        let (_, acks) = extract_acks(&reply[0]);
        assert!(!acks.is_empty());
        assert_eq!(acks[0], 0);
    }

    /// Piggybacked Acks fill only the room the payload leaves: they never push
    /// a frame past the MTU and never split a packet into an extra fragment.
    ///
    /// Acks now wait for an outgoing frame instead of leaving on receipt, so
    /// they are pending on most sends. Reserving a fixed 10 B per Ack up front
    /// split every near-MTU packet in two whenever any were queued, and
    /// under-reserved for the 12 B an 8-byte TxSequence (e.g. NFD's random
    /// initial one) encodes to.
    #[test]
    fn pending_acks_never_cost_an_extra_fragment_or_overrun_the_mtu() {
        const MTU: usize = 1452;
        let big_seq = |i: u64| (1u64 << 40) + i; // 8-byte NNI: the largest Ack TLV

        // A packet that exactly fills one frame: no room, Acks stay queued.
        let mut rel = LpReliability::new(MTU);
        for i in 0..MAX_PIGGYBACKED_ACKS as u64 {
            rel.on_receive(&reliable_frame(big_seq(i)));
        }
        let full = vec![0xAB; MTU - FRAG_OVERHEAD];
        let wires = rel.on_send(&full);
        assert_eq!(
            wires.len(),
            1,
            "pending Acks must not fragment a fitting packet"
        );
        assert!(wires[0].len() <= MTU);
        assert!(extract_acks(&wires[0]).1.is_empty(), "no room, no Acks");
        assert_eq!(rel.acks_pending(), MAX_PIGGYBACKED_ACKS);

        // A packet leaving room for some: those that fit ride, the frame still fits.
        let partial = vec![0xAB; MTU - FRAG_OVERHEAD - 5 * ack_tlv_len(big_seq(0))];
        let wires = rel.on_send(&partial);
        assert_eq!(wires.len(), 1);
        assert!(wires[0].len() <= MTU, "{} > MTU", wires[0].len());
        assert_eq!(extract_acks(&wires[0]).1.len(), 5);

        // A multi-fragment packet: the Acks ride its short last fragment.
        let big = vec![0xAB; 3 * (MTU - FRAG_OVERHEAD) + 100];
        let wires = rel.on_send(&big);
        assert_eq!(wires.len(), 4);
        for w in &wires {
            assert!(w.len() <= MTU, "{} > MTU", w.len());
        }
        let carried: Vec<usize> = wires.iter().map(|w| extract_acks(w).1.len()).collect();
        assert_eq!(carried, vec![0, 0, 0, MAX_PIGGYBACKED_ACKS - 5]);
        assert_eq!(rel.acks_pending(), 0);
        assert_eq!(rel.acks_sent(), MAX_PIGGYBACKED_ACKS as u64);
    }

    /// The idle-Ack flush packs every pending Ack into as few packets as the
    /// MTU allows -- one, at any realistic 5 ms backlog -- and never overruns it.
    #[test]
    fn flush_acks_packs_pending_acks_into_mtu_sized_packets() {
        const MTU: usize = 1452;
        let mut rel = LpReliability::new(MTU);
        for seq in 0..10 {
            rel.on_receive(&reliable_frame(seq));
        }
        let one = rel.flush_acks(usize::MAX).expect("Acks pending");
        assert_eq!(
            extract_acks(&one).1.as_slice(),
            &(0..10).collect::<Vec<_>>()[..]
        );
        assert!(
            rel.flush_acks(usize::MAX).is_none(),
            "one packet carried them all"
        );

        // A backlog larger than one MTU splits, losing nothing.
        for seq in 0..1000u64 {
            rel.on_receive(&reliable_frame((1 << 40) + seq));
        }
        let mut packets = 0;
        let mut acked = 0;
        while let Some(p) = rel.flush_acks(usize::MAX) {
            assert!(p.len() <= MTU, "{} > MTU", p.len());
            acked += extract_acks(&p).1.len();
            packets += 1;
        }
        assert_eq!(acked, 1000);
        assert_eq!(
            packets,
            1000usize.div_ceil((MTU - ACK_PACKET_OVERHEAD) / 12)
        );
        assert_eq!(rel.acks_sent(), 1010);
    }

    #[test]
    fn quic_strategy_lower_initial_rto() {
        let cfg = ReliabilityConfig {
            rto_strategy: RtoStrategy::Quic,
            ..Default::default()
        };
        let rel = LpReliability::from_config(1400, cfg);
        assert_eq!(rel.rto_us, QUIC_INITIAL_RTO_US);
        assert!(rel.rto_us < RFC6298_INITIAL_RTO_US);
    }

    #[test]
    fn quic_strategy_converges_tighter() {
        let cfg = ReliabilityConfig {
            rto_strategy: RtoStrategy::Quic,
            ..Default::default()
        };
        let mut rel = LpReliability::from_config(1400, cfg);
        for _ in 0..10 {
            rel.update_rto(500.0);
        }
        assert!(rel.rto_us < RFC6298_MIN_RTO_US);
    }

    #[test]
    fn fixed_strategy_never_changes() {
        let cfg = ReliabilityConfig {
            rto_strategy: RtoStrategy::Fixed { rto_us: 50_000 },
            ..Default::default()
        };
        let mut rel = LpReliability::from_config(1400, cfg);
        assert_eq!(rel.rto_us, 50_000);
        for _ in 0..20 {
            rel.update_rto(1_000.0);
        }
        assert_eq!(rel.rto_us, 50_000);
    }

    #[test]
    fn min_rtt_strategy_tracks_minimum() {
        let cfg = ReliabilityConfig {
            rto_strategy: RtoStrategy::MinRtt { margin_us: 5_000 },
            ..Default::default()
        };
        let mut rel = LpReliability::from_config(1400, cfg);
        rel.update_rto(10_000.0);
        rel.update_rto(8_000.0);
        rel.update_rto(15_000.0);
        assert_eq!(rel.rto_us, 8_000 + 5_000);
    }

    #[test]
    fn apply_config_resets_state() {
        let mut rel = LpReliability::new(1400);
        for _ in 0..10 {
            rel.update_rto(500.0);
        }
        assert_ne!(rel.srtt_us, 0.0);

        rel.apply_config(ReliabilityConfig {
            rto_strategy: RtoStrategy::Fixed { rto_us: 100_000 },
            ..Default::default()
        });
        assert_eq!(rel.rto_us, 100_000);
        assert_eq!(rel.srtt_us, 0.0);
        assert_eq!(rel.min_rtt_us, u64::MAX);
    }

    #[test]
    fn presets_are_consistent() {
        let local = LpReliability::from_config(1400, ReliabilityConfig::local());
        let eth = LpReliability::from_config(1400, ReliabilityConfig::ethernet());
        let wifi = LpReliability::from_config(1400, ReliabilityConfig::wifi());

        assert!(local.rto_us < eth.rto_us);
        assert!(wifi.config().max_retries > eth.config().max_retries);
    }

    /// On a local-mesh RTT, RFC6298 pins at its floor while Quic tracks the
    /// link — a ~40x difference in how fast a loss can be recovered.
    ///
    /// RFC6298's 100 ms granularity and 200 ms floor are WAN-TCP numbers; this
    /// fleet's mesh runs ~1-2 ms RTT, and `rto=200000µs` was read straight off
    /// a live face — the clamp binding, not an estimate. Because a predictive
    /// stream delivers in cursor order, each recovery head-of-line-blocks the
    /// frames behind it for that whole window.
    ///
    /// `wifi()` deliberately still selects RFC6298. Quic was tried on the
    /// fleet (3ae75e41) and had to be reverted: its ~4.5 ms RTO undercut the
    /// Ack delay of the day, so the sender retransmitted before an Ack was
    /// physically possible. Acks now wait at most the 5 ms idle-Ack tick (or
    /// ride an outgoing frame), and the estimator must be shown to converge
    /// over that delay on hardware before the profile switches. This test pins
    /// the MEASURED difference so the motivation survives the deferral.
    #[test]
    fn rfc6298_pins_at_its_floor_on_a_mesh_rtt_where_quic_tracks_the_link() {
        const MESH_RTT_US: f64 = 1_500.0; // ~1.5 ms, measured on the fleet

        let base = ReliabilityConfig::wifi();
        let mut rfc = LpReliability::from_config(
            1400,
            ReliabilityConfig {
                rto_strategy: RtoStrategy::Rfc6298,
                ..base.clone()
            },
        );
        let mut quic = LpReliability::from_config(
            1400,
            ReliabilityConfig {
                rto_strategy: RtoStrategy::Quic,
                ..base
            },
        );
        for _ in 0..20 {
            rfc.update_rto(MESH_RTT_US);
            quic.update_rto(MESH_RTT_US);
        }

        assert_eq!(
            rfc.rto_us(),
            RFC6298_MIN_RTO_US,
            "RFC6298 pins at its 200 ms floor on a 1.5 ms link"
        );
        assert!(
            quic.rto_us() < 50_000,
            "Quic must track the link, not a WAN floor (got {} µs)",
            quic.rto_us()
        );
        assert!(
            quic.rto_us() >= MESH_RTT_US as u64,
            "but must still cover the RTT (got {} µs)",
            quic.rto_us()
        );
    }

    #[test]
    fn unacked_map_capped_at_max() {
        let mut rel = LpReliability::new(1400);
        for _ in 0..(MAX_UNACKED + 100) {
            rel.on_send(&small_packet());
        }
        assert!(rel.unacked_count() <= MAX_UNACKED);
    }

    /// A clock that moves only when told to.
    struct ManualClock {
        base: Instant,
        offset_us: std::sync::atomic::AtomicU64,
    }

    impl ManualClock {
        fn advance_ms(&self, ms: u64) {
            self.offset_us
                .fetch_add(ms * 1_000, std::sync::atomic::Ordering::Relaxed);
        }
    }

    impl Now for ManualClock {
        fn now(&self) -> Instant {
            self.base
                + std::time::Duration::from_micros(
                    self.offset_us.load(std::sync::atomic::Ordering::Relaxed),
                )
        }
    }

    /// RTO expiry, retransmission and give-up follow the injected clock alone:
    /// the clock jumps, no wall time passes, and the frame is resent exactly
    /// when its RTO has elapsed on that clock — which is what lets a simulated
    /// link retransmit on virtual time instead of on how fast the host ran.
    #[test]
    fn rto_expiry_follows_the_injected_clock() {
        let clock = Arc::new(ManualClock {
            base: Instant::now(),
            offset_us: std::sync::atomic::AtomicU64::new(0),
        });
        let mut rel = LpReliability::from_config(
            1400,
            ReliabilityConfig {
                rto_strategy: RtoStrategy::Fixed { rto_us: 200_000 },
                max_retries: 1,
                ..Default::default()
            },
        );
        rel.set_clock(Arc::clone(&clock) as Arc<dyn Now>);
        rel.on_send(&small_packet());

        clock.advance_ms(199);
        assert!(
            rel.check_retransmit(usize::MAX).is_empty(),
            "RTO not yet elapsed"
        );
        clock.advance_ms(1);
        assert_eq!(
            rel.check_retransmit(usize::MAX).len(),
            1,
            "resent once RTO elapses"
        );
        assert!(
            rel.check_retransmit(usize::MAX).is_empty(),
            "the resend restarts its RTO"
        );
        clock.advance_ms(200);
        assert!(
            rel.check_retransmit(usize::MAX).is_empty(),
            "retries exhausted: give up"
        );
        assert_eq!(rel.rto_expirations(), 1);
        assert_eq!(rel.unacked_count(), 0);
    }

    /// Reassemble the packet in `frames` the way the engine's decode stage does.
    fn reassemble(frames: &[Bytes]) -> Option<Bytes> {
        use ndn_packet::fragment::ReassemblyBuffer;
        use ndn_packet::lp::extract_fragment;

        let mut rb = ReassemblyBuffer::default();
        let mut done = None;
        for w in frames {
            let h = extract_fragment(w).expect("fragment header present");
            let base = h
                .sequence
                .checked_sub(h.frag_index)
                .expect("Sequence >= FragIndex");
            if let Some(pkt) = rb.process(
                0,
                base,
                h.frag_index,
                h.frag_count,
                Bytes::copy_from_slice(&w[h.frag_start..h.frag_end]),
            ) {
                done = Some(pkt);
            }
        }
        done
    }

    /// A QUIC link's datagram size can fall below the size its frames were
    /// built for (path MTU black-hole recovery resets it to the minimum). A
    /// repair resent as built is then over the path's size and the datagram
    /// layer drops it: a frame lost, "datagram over the path size, dropped".
    /// The repair must be the same packet cut to the limit of NOW.
    #[test]
    fn a_fast_retransmit_is_cut_again_when_the_frame_limit_fell() {
        let packet: Vec<u8> = (0..3000u32).map(|i| (i % 251) as u8).collect();
        let mut tx = LpReliability::from_config(1400, ReliabilityConfig::wifi());
        let mut rx = LpReliability::new(1400);

        let group = tx.on_send(&packet);
        assert_eq!(group.len(), 3, "the packet goes out as three fragments");
        assert!(
            group.iter().any(|w| w.len() > 1200),
            "precondition: a fragment built for 1400 is over the limit below"
        );
        // Three later frames arrive, so the group below them is declared lost.
        for _ in 0..3 {
            let wire = tx.on_send(&small_packet())[0].clone();
            rx.on_receive(&wire);
        }
        tx.on_receive(&rx.flush_acks(usize::MAX).unwrap());

        let limit = 1200;
        let repairs = tx.take_fast_retransmits(limit);
        assert!(!repairs.is_empty(), "the lost group is repaired");
        for w in &repairs {
            assert!(
                w.len() <= limit,
                "a {} B repair over the {limit} B frame limit",
                w.len()
            );
        }
        assert_eq!(
            reassemble(&repairs).expect("the repairs reassemble"),
            Bytes::from(packet),
            "the repair is the same packet"
        );
        assert_eq!(
            tx.unacked_count(),
            repairs.len(),
            "the old group is no longer tracked, the new one is"
        );
    }

    /// The same for a packet that went out whole and is resent on its RTO: it
    /// no longer fits one frame, so it is fragmented; a recut does not
    /// restart the retry count.
    #[test]
    fn an_rto_retransmit_is_cut_again_when_the_frame_limit_fell() {
        let clock = Arc::new(ManualClock {
            base: Instant::now(),
            offset_us: std::sync::atomic::AtomicU64::new(0),
        });
        let mut tx = LpReliability::from_config(
            1400,
            ReliabilityConfig {
                rto_strategy: RtoStrategy::Fixed { rto_us: 200_000 },
                max_retries: 1,
                ..Default::default()
            },
        );
        tx.set_clock(Arc::clone(&clock) as Arc<dyn Now>);
        let packet: Vec<u8> = (0..1300u32).map(|i| (i % 251) as u8).collect();
        let whole = tx.on_send(&packet);
        assert_eq!(whole.len(), 1, "precondition: it goes out whole");
        assert!(whole[0].len() > 1200, "precondition: over the limit below");

        clock.advance_ms(200);
        let limit = 1200;
        let repairs = tx.check_retransmit(limit);
        assert!(repairs.len() > 1, "cut into several frames");
        for w in &repairs {
            assert!(
                w.len() <= limit,
                "a {} B repair over the {limit} B frame limit",
                w.len()
            );
        }
        assert_eq!(
            reassemble(&repairs).expect("the repairs reassemble"),
            Bytes::from(packet)
        );

        clock.advance_ms(200);
        assert!(
            tx.check_retransmit(limit).is_empty(),
            "retries are counted across the recut: the packet is given up"
        );
        assert_eq!(tx.unacked_count(), 0);
    }

    /// A burst received between two ticks leaves hundreds of Acks owed. They
    /// go out in packets that fit the transport's limit, none of them lost:
    /// the face's own threshold (the default is 8800) is not what a QUIC
    /// datagram takes.
    #[test]
    fn standalone_acks_are_split_to_the_frame_limit() {
        let mut rx = LpReliability::new(8800);
        for seq in 0..1000u64 {
            rx.on_receive(&reliable_frame(seq));
        }
        let limit = 1200;
        let mut acked = 0;
        while let Some(p) = rx.flush_acks(limit) {
            assert!(
                p.len() <= limit,
                "a {} B Ack packet over the {limit} B limit",
                p.len()
            );
            acked += extract_acks(&p).1.len();
        }
        assert_eq!(acked, 1000, "every Ack is sent");
    }
}

#[cfg(test)]
mod duplicate_suppression_tests {
    use super::*;

    fn reliable_frame(tx_seq: u64) -> Bytes {
        encode_lp_reliable(&[0x05, 0x03, 0x07, 0x01, 0xAA], tx_seq, None, &[])
    }

    /// A peer retransmission must be reported as a DUPLICATE so the caller
    /// drops it before reassembly/forwarding — but must still be Acked.
    ///
    /// Without the drop, the duplicate reaches the PIT, which sees an Interest
    /// whose nonce it already holds and misreads a link-layer retransmission as
    /// a forwarding loop (NFD suppresses it in
    /// `LpReliability::processIncomingPacket`). Without the Ack, the peer never
    /// learns we have it and retransmits again.
    #[test]
    fn a_retransmitted_frame_is_reported_duplicate_but_still_acked() {
        let mut rel = LpReliability::new(1400);
        const TX: u64 = 77;

        assert!(
            !rel.on_receive(&reliable_frame(TX)),
            "first arrival is not a duplicate"
        );
        assert!(
            rel.on_receive(&reliable_frame(TX)),
            "retransmission must be flagged duplicate"
        );
        assert!(
            rel.on_receive(&reliable_frame(TX)),
            "and stay flagged while in the window"
        );
        assert_eq!(rel.duplicate_frames(), 2);

        // Every arrival queued an Ack, duplicates included.
        let acks = rel.flush_acks(usize::MAX).expect("Acks queued");
        let (_tx, list) = extract_acks(&acks);
        assert_eq!(
            list.iter().filter(|&&a| a == TX).count(),
            3,
            "each arrival, duplicate or not, owes the peer an Ack"
        );
    }

    /// Distinct frames must not be mistaken for each other.
    #[test]
    fn distinct_txsequences_are_not_duplicates() {
        let mut rel = LpReliability::new(1400);
        for tx in 0..50u64 {
            assert!(
                !rel.on_receive(&reliable_frame(tx)),
                "tx={tx} is first-seen"
            );
        }
        assert_eq!(rel.duplicate_frames(), 0);
    }

    /// The peer resends a frame whose Ack it lost one of its RTOs later, on its
    /// next retransmit tick — so the copy lands a little MORE than one RTO after
    /// the original. It must still be caught: with both ends at the 200 ms RTO
    /// floor, a one-RTO window let it through to reassembly and the PIT as new.
    #[test]
    fn a_retransmission_one_peer_rto_later_is_still_a_duplicate() {
        struct StepClock {
            base: Instant,
            offset_ms: std::sync::atomic::AtomicU64,
        }
        impl Now for StepClock {
            fn now(&self) -> Instant {
                self.base
                    + std::time::Duration::from_millis(
                        self.offset_ms.load(std::sync::atomic::Ordering::Relaxed),
                    )
            }
        }
        let clock = Arc::new(StepClock {
            base: Instant::now(),
            offset_ms: std::sync::atomic::AtomicU64::new(0),
        });
        let mut rel = LpReliability::from_config(
            1400,
            ReliabilityConfig {
                rto_strategy: RtoStrategy::Fixed { rto_us: 200_000 },
                ..Default::default()
            },
        );
        rel.set_clock(Arc::clone(&clock) as Arc<dyn Now>);

        assert!(!rel.on_receive(&reliable_frame(9)));
        // Peer RTO (200 ms, same as ours) plus one 50 ms retransmit-pump tick.
        clock
            .offset_ms
            .store(250, std::sync::atomic::Ordering::Relaxed);
        assert!(
            rel.on_receive(&reliable_frame(9)),
            "the peer's RTO retransmission must be recognised as a duplicate"
        );
    }

    /// The dedup window is bounded: entries age out after two RTOs, so a long
    /// flow cannot grow it without limit.
    #[test]
    fn dedup_window_ages_out_and_stays_bounded() {
        let mut rel = LpReliability::from_config(
            1400,
            ReliabilityConfig {
                rto_strategy: RtoStrategy::Fixed { rto_us: 1 },
                ..Default::default()
            },
        );
        for tx in 0..200u64 {
            rel.on_receive(&reliable_frame(tx));
            std::thread::sleep(std::time::Duration::from_micros(2));
        }
        assert!(
            rel.recent_recv.len() < 200,
            "window must age out (holding {})",
            rel.recent_recv.len()
        );
    }
}

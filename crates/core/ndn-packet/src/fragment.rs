//! NDNLPv2 fragmentation and reassembly. Splits network-layer packets into
//! MTU-sized LpPacket fragments carrying `Sequence` / `FragIndex` /
//! `FragCount`, and reassembles them on the receive side.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use web_time::Instant;

use bytes::Bytes;
use ndn_tlv::TlvWriter;

use crate::tlv_type;

pub const DEFAULT_UDP_MTU: usize = 1400;
/// How long a partial reassembly group may sit before it is discarded.
///
/// Also the sweep interval used by the forwarder's reassembly sweeper — see
/// `Engine::purge_expired_reassembly`. `process` purges only when a face's
/// table is full, so something must call `purge_expired` on a timer for this
/// timeout to mean anything.
pub const DEFAULT_REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(5);

/// LpPacket TLV envelope + Sequence(8) + FragIndex(max 4) + FragCount(max 4)
/// + Fragment TLV header. Conservative estimate.
pub const FRAG_OVERHEAD: usize = 50;

/// Fragment a network-layer packet into NDNLPv2 LpPacket fragments.
///
/// A `mtu` smaller than [`FRAG_OVERHEAD`] clamps to a 1-byte payload rather than
/// panicking (audit X-5) — real faces validate their MTU well above the overhead
/// (e.g. `clamp_ether_mtu`), so this only guards a misconfiguration. The input
/// packet is itself MTU-bounded, so the fragment count stays bounded too.
pub fn fragment_packet(packet: &[u8], mtu: usize, base_seq: u64) -> Vec<Bytes> {
    let payload_cap = mtu.saturating_sub(FRAG_OVERHEAD).max(1);

    let frag_count = packet.len().div_ceil(payload_cap);

    let mut fragments = Vec::with_capacity(frag_count);
    for i in 0..frag_count {
        let start = i * payload_cap;
        let end = (start + payload_cap).min(packet.len());
        let chunk = &packet[start..end];

        let mut w = TlvWriter::new();
        w.write_nested(tlv_type::LP_PACKET, |w| {
            // NDNLPv2 §6.3: Sequence, FragIndex, FragCount MUST be exactly
            // 8-byte NonNegativeInteger. NFD rejects shorter encodings with
            // "must contain a 64-bit integer" parse error.
            w.write_tlv(tlv_type::LP_SEQUENCE, &(base_seq + i as u64).to_be_bytes());
            w.write_tlv(tlv_type::LP_FRAG_INDEX, &(i as u64).to_be_bytes());
            w.write_tlv(tlv_type::LP_FRAG_COUNT, &(frag_count as u64).to_be_bytes());
            w.write_tlv(tlv_type::LP_FRAGMENT, chunk);
        });
        fragments.push(w.finish());
    }

    fragments
}

struct Pending {
    fragments: Vec<Option<Bytes>>,
    frag_count: usize,
    received: usize,
    created: Instant,
}

/// Maximum fragments per network-layer packet, matching NFD's
/// `nMaxFragments = 400`. `FragCount` values above this are rejected before
/// any allocation.
pub const MAX_FRAGMENTS: u64 = 400;

/// Cap on concurrent partial-reassembly groups. Without it, a peer sending
/// first-fragments of never-completed groups could grow memory between
/// `purge_expired` ticks.
pub const MAX_PENDING_PACKETS: usize = 1024;

/// Counters for diagnosing multi-fragment delivery on a lossy link.
///
/// A packet that needs N fragments is all-or-nothing at this layer: the group
/// is only handed up once every index has arrived, so on a lossy link the
/// completion rate falls roughly as (1-p)^N while single-fragment traffic is
/// barely touched. That asymmetry is invisible in aggregate byte counters and
/// is exactly what these expose.
#[derive(Debug, Default, Clone, Copy)]
pub struct ReassemblyStats {
    /// Fragments accepted into a group (index not already held).
    pub fragments_in: u64,
    /// Groups handed up complete.
    pub completed: u64,
    /// Groups discarded by `purge_expired` before completing.
    pub timed_out: u64,
    /// Fragments belonging to a group that later timed out — wasted airtime.
    pub fragments_wasted: u64,
    /// Fragments the buffer REFUSED to store (malformed `FragCount`, index
    /// out of range, or a `FragCount` disagreeing with the group already
    /// held). The link layer has already Acked these, so the sender believes
    /// they arrived and will never retransmit them — their whole group is
    /// then unrecoverable.
    pub fragments_rejected: u64,
    /// Partial groups discarded to stay under `MAX_PENDING_PACKETS`. Same
    /// hazard: every fragment already Acked is now unrecoverable.
    pub groups_evicted: u64,
}

/// Time source for reassembly timeouts. The forwarder passes its runtime clock
/// (`ndn_runtime::Now::now`) so partial groups age in the engine's time —
/// virtual time under a simulated runtime. With the host clock, a simulation
/// that ran slower than [`DEFAULT_REASSEMBLY_TIMEOUT`] of wall time purged
/// groups that were live in simulated time, so whether a fragmented packet
/// arrived depended on how fast the host ran.
pub type ReassemblyClock = Arc<dyn Fn() -> Instant + Send + Sync>;

fn wall_clock() -> ReassemblyClock {
    Arc::new(Instant::now)
}

pub struct ReassemblyBuffer {
    /// Keyed by `(endpoint_id, seq)`. Multi-access faces (UDP multicast,
    /// Ethernet, BLE multicast) must pass distinct endpoint identifiers per
    /// remote source so peers sharing a Sequence value do not collide.
    /// Unicast faces pass `0`. Mirrors NFD's `(EndpointId, Sequence)` key.
    pending: HashMap<(u64, u64), Pending>,
    timeout: Duration,
    stats: ReassemblyStats,
    clock: ReassemblyClock,
}

impl ReassemblyBuffer {
    /// A buffer timed on the system clock; see [`Self::with_clock`].
    pub fn new(timeout: Duration) -> Self {
        Self {
            pending: HashMap::new(),
            timeout,
            stats: ReassemblyStats::default(),
            clock: wall_clock(),
        }
    }

    /// Time group creation and expiry on `clock` instead of the system clock.
    pub fn with_clock(mut self, clock: ReassemblyClock) -> Self {
        self.clock = clock;
        self
    }

    /// Snapshot of the multi-fragment delivery counters.
    pub fn stats(&self) -> ReassemblyStats {
        self.stats
    }

    /// Returns `Some(complete_packet)` when all fragments have arrived.
    /// `endpoint_id` distinguishes remote senders on a multi-access face;
    /// unicast faces pass `0`.
    pub fn process(
        &mut self,
        endpoint_id: u64,
        seq: u64,
        frag_index: u64,
        frag_count: u64,
        fragment: Bytes,
    ) -> Option<Bytes> {
        // Bound `frag_count` before any allocation: an attacker-supplied
        // `FragCount = u32::MAX` would otherwise trigger a `usize::MAX`-sized
        // `vec![None; count]` below.
        if frag_count == 0 || frag_count > MAX_FRAGMENTS {
            self.stats.fragments_rejected += 1;
            return None;
        }
        let count = frag_count as usize;
        let idx = frag_index as usize;

        if idx >= count {
            self.stats.fragments_rejected += 1;
            return None;
        }

        let key = (endpoint_id, seq);
        // A group past its timeout that was not purged yet is absent.
        if let Some(held) = self.pending.get(&key)
            && (self.clock)().saturating_duration_since(held.created) >= self.timeout
            && let Some(late) = self.pending.remove(&key)
        {
            self.stats.timed_out += 1;
            self.stats.fragments_wasted += late.received as u64;
        }
        // New keys honor the cap: purge expired entries, then evict the
        // oldest if still over. Continuing fragment groups bypass the check.
        if !self.pending.contains_key(&key) && self.pending.len() >= MAX_PENDING_PACKETS {
            self.purge_expired();
            if self.pending.len() >= MAX_PENDING_PACKETS
                && let Some(oldest_key) = self
                    .pending
                    .iter()
                    .min_by_key(|(_, v)| v.created)
                    .map(|(k, _)| *k)
                && let Some(dropped) = self.pending.remove(&oldest_key)
            {
                self.stats.groups_evicted += 1;
                self.stats.fragments_wasted += dropped.received as u64;
            }
        }
        let entry = self.pending.entry(key).or_insert_with(|| Pending {
            fragments: vec![None; count],
            frag_count: count,
            received: 0,
            created: (self.clock)(),
        });

        if entry.frag_count != count || idx >= entry.frag_count {
            self.stats.fragments_rejected += 1;
            return None;
        }

        if entry.fragments[idx].is_none() {
            entry.received += 1;
            self.stats.fragments_in += 1;
        }
        entry.fragments[idx] = Some(fragment);

        if entry.received == entry.frag_count {
            self.stats.completed += 1;
            let entry = self.pending.remove(&key).unwrap();
            let total_len: usize = entry
                .fragments
                .iter()
                .map(|f| f.as_ref().unwrap().len())
                .sum();
            let mut buf = Vec::with_capacity(total_len);
            for frag in &entry.fragments {
                buf.extend_from_slice(frag.as_ref().unwrap());
            }
            Some(Bytes::from(buf))
        } else {
            None
        }
    }

    pub fn purge_expired(&mut self) {
        let timeout = self.timeout;
        let now = (self.clock)();
        let mut timed_out = 0u64;
        let mut wasted = 0u64;
        self.pending.retain(|_, v| {
            let live = now.saturating_duration_since(v.created) < timeout;
            if !live {
                timed_out += 1;
                wasted += v.received as u64;
            }
            live
        });
        self.stats.timed_out += timed_out;
        self.stats.fragments_wasted += wasted;
    }

    /// How long until the first partial group times out (zero: one has); `None`
    /// when there is none.
    pub fn expires_in(&self) -> Option<Duration> {
        let oldest = self.pending.values().map(|v| v.created).min()?;
        let age = (self.clock)().saturating_duration_since(oldest);
        Some(self.timeout.saturating_sub(age))
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }
}

impl Default for ReassemblyBuffer {
    fn default() -> Self {
        Self::new(DEFAULT_REASSEMBLY_TIMEOUT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `(endpoint_id, seq)` keying isolates concurrent fragmenting peers on
    /// a multi-access face: two peers using the same `seq=42` must not
    /// overwrite each other's first fragment.
    #[test]
    fn n02_per_endpoint_keying_isolates_overlapping_sequences() {
        let mut buf = ReassemblyBuffer::default();

        let _ = buf.process(1, 42, 0, 2, Bytes::from_static(&[0xAA]));
        let _ = buf.process(2, 42, 0, 2, Bytes::from_static(&[0xBB]));

        assert_eq!(
            buf.pending.len(),
            2,
            "two endpoints with overlapping seq must produce two pending entries"
        );

        let a = buf
            .process(1, 42, 1, 2, Bytes::from_static(&[0xAA, 0xAA]))
            .expect("peer A reassembly should complete");
        assert_eq!(a.as_ref(), &[0xAA, 0xAA, 0xAA][..]);

        assert_eq!(buf.pending.len(), 1, "peer A's entry consumed");

        let b = buf
            .process(2, 42, 1, 2, Bytes::from_static(&[0xBB, 0xBB]))
            .expect("peer B reassembly should complete");
        assert_eq!(
            b.as_ref(),
            &[0xBB, 0xBB, 0xBB][..],
            "peer B's payload must NOT have been clobbered by peer A's same-seq write"
        );
        assert_eq!(buf.pending.len(), 0);
    }

    #[test]
    fn n01_oversized_frag_count_does_not_allocate() {
        let mut buf = ReassemblyBuffer::default();
        let result = buf.process(
            /* endpoint_id */ 0,
            /* seq */ 1,
            /* frag_index */ 0,
            /* frag_count */ u32::MAX as u64,
            Bytes::from_static(&[0xAA]),
        );
        assert!(
            result.is_none(),
            "process must return None for FragCount > MAX_FRAGMENTS"
        );
        // No Pending entry implies no allocation in the `vec![None; count]` path.
        assert!(buf.pending.is_empty(), "no Pending entry should be created");
    }

    #[test]
    fn n01_frag_count_at_limit_is_accepted() {
        let mut buf = ReassemblyBuffer::default();
        let result = buf.process(0, 2, 0, MAX_FRAGMENTS, Bytes::from_static(&[0xBB]));
        assert!(
            result.is_none(),
            "single fragment of multi-frag set is incomplete"
        );
        assert_eq!(
            buf.pending.len(),
            1,
            "Pending entry created for in-range FragCount"
        );
    }

    #[test]
    fn single_fragment_roundtrip() {
        let data = vec![0x06, 0x03, 0xAA, 0xBB, 0xCC]; // small "Data"
        let frags = fragment_packet(&data, DEFAULT_UDP_MTU, 100);
        assert_eq!(frags.len(), 1);

        let lp = crate::lp::LpPacket::decode(frags[0].clone()).unwrap();
        assert_eq!(lp.sequence, Some(100));
        assert_eq!(lp.frag_index, Some(0));
        assert_eq!(lp.frag_count, Some(1));
        assert_eq!(lp.fragment.as_deref().unwrap(), &data[..]);
    }

    #[test]
    fn multi_fragment_roundtrip() {
        // Create a packet larger than the MTU.
        let data: Vec<u8> = (0..3000).map(|i| (i % 256) as u8).collect();
        let frags = fragment_packet(&data, 200, 42);
        assert!(
            frags.len() > 1,
            "expected multiple fragments, got {}",
            frags.len()
        );

        let mut buf = ReassemblyBuffer::default();
        let mut result = None;
        for (i, frag_bytes) in frags.iter().enumerate() {
            let lp = crate::lp::LpPacket::decode(frag_bytes.clone()).unwrap();
            assert_eq!(lp.sequence, Some(42 + i as u64));
            assert!(lp.is_fragmented());

            let base_seq = lp.sequence.unwrap() - lp.frag_index.unwrap();
            result = buf.process(
                /* endpoint_id */ 0,
                base_seq,
                lp.frag_index.unwrap(),
                lp.frag_count.unwrap(),
                lp.fragment.unwrap(),
            );
        }

        let reassembled = result.expect("reassembly should complete");
        assert_eq!(reassembled.as_ref(), &data[..]);
        assert_eq!(buf.pending_count(), 0);
    }

    fn base_seq(lp: &crate::lp::LpPacket) -> u64 {
        lp.sequence.unwrap() - lp.frag_index.unwrap()
    }

    #[test]
    fn out_of_order_reassembly() {
        let data: Vec<u8> = (0..3000).map(|i| (i % 256) as u8).collect();
        let frags = fragment_packet(&data, 200, 7);
        assert!(frags.len() > 2);

        let mut buf = ReassemblyBuffer::default();
        let mut result = None;
        for frag_bytes in frags.iter().rev() {
            let lp = crate::lp::LpPacket::decode(frag_bytes.clone()).unwrap();
            result = buf.process(
                0,
                base_seq(&lp),
                lp.frag_index.unwrap(),
                lp.frag_count.unwrap(),
                lp.fragment.unwrap(),
            );
        }

        let reassembled = result.expect("out-of-order reassembly should complete");
        assert_eq!(reassembled.as_ref(), &data[..]);
    }

    #[test]
    fn duplicate_fragment_handled() {
        let data: Vec<u8> = (0..3000).map(|i| (i % 256) as u8).collect();
        let frags = fragment_packet(&data, 200, 1);

        let mut buf = ReassemblyBuffer::default();
        for frag_bytes in &frags[..frags.len() - 1] {
            let lp = crate::lp::LpPacket::decode(frag_bytes.clone()).unwrap();
            let r = buf.process(
                0,
                base_seq(&lp),
                lp.frag_index.unwrap(),
                lp.frag_count.unwrap(),
                lp.fragment.unwrap(),
            );
            assert!(r.is_none());
        }
        let lp0 = crate::lp::LpPacket::decode(frags[0].clone()).unwrap();
        let r = buf.process(
            0,
            base_seq(&lp0),
            lp0.frag_index.unwrap(),
            lp0.frag_count.unwrap(),
            lp0.fragment.unwrap(),
        );
        assert!(r.is_none());

        let lp_last = crate::lp::LpPacket::decode(frags.last().unwrap().clone()).unwrap();
        let r = buf.process(
            0,
            base_seq(&lp_last),
            lp_last.frag_index.unwrap(),
            lp_last.frag_count.unwrap(),
            lp_last.fragment.unwrap(),
        );
        assert!(r.is_some());
    }

    #[test]
    fn purge_expired() {
        let data: Vec<u8> = (0..3000).map(|i| (i % 256) as u8).collect();
        let frags = fragment_packet(&data, 200, 1);

        let mut buf = ReassemblyBuffer::new(Duration::from_millis(0));
        let lp = crate::lp::LpPacket::decode(frags[0].clone()).unwrap();
        buf.process(
            0,
            base_seq(&lp),
            lp.frag_index.unwrap(),
            lp.frag_count.unwrap(),
            lp.fragment.unwrap(),
        );
        assert_eq!(buf.pending_count(), 1);

        buf.purge_expired();
        assert_eq!(buf.pending_count(), 0);
    }

    /// A partial group expires when the injected clock says the timeout has
    /// passed, and not before — no wall time passes in this test. The engine
    /// injects its runtime clock, so under a simulator groups age in virtual
    /// time rather than in however long the host took.
    #[test]
    fn expiry_follows_the_injected_clock() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let base = Instant::now();
        let offset_ms = Arc::new(AtomicU64::new(0));
        let clock: ReassemblyClock = {
            let offset_ms = Arc::clone(&offset_ms);
            Arc::new(move || base + Duration::from_millis(offset_ms.load(Ordering::Relaxed)))
        };
        let mut buf = ReassemblyBuffer::new(Duration::from_secs(5)).with_clock(clock);
        let frags = fragment_packet(&[7u8; 3000], 200, 1);
        let lp = crate::lp::LpPacket::decode(frags[0].clone()).unwrap();
        buf.process(
            0,
            base_seq(&lp),
            lp.frag_index.unwrap(),
            lp.frag_count.unwrap(),
            lp.fragment.unwrap(),
        );

        offset_ms.store(4_999, Ordering::Relaxed);
        buf.purge_expired();
        assert_eq!(buf.pending_count(), 1, "still inside the timeout");
        offset_ms.store(5_000, Ordering::Relaxed);
        buf.purge_expired();
        assert_eq!(buf.pending_count(), 0, "timed out on the injected clock");
        assert_eq!(buf.stats().timed_out, 1);
    }

    /// `process` does NOT sweep on its own — only when the table is FULL.
    ///
    /// So an abandoned group (a lost fragment means its siblings never
    /// complete) sits indefinitely, and `timed_out` / `fragments_wasted` stay
    /// at zero however much traffic is being abandoned. That makes the
    /// counters actively misleading without a periodic sweeper, which is why
    /// the forwarder runs one (`Engine::purge_expired_reassembly`). Pin the
    /// gap so nobody "optimises" the sweeper away.
    #[test]
    fn process_alone_never_expires_a_stale_group() {
        let data: Vec<u8> = (0..3000).map(|i| (i % 256) as u8).collect();
        let frags = fragment_packet(&data, 200, 1);

        let mut buf = ReassemblyBuffer::new(Duration::from_millis(0));
        let lp = crate::lp::LpPacket::decode(frags[0].clone()).unwrap();
        let got = buf.process(
            0,
            base_seq(&lp),
            lp.frag_index.unwrap(),
            lp.frag_count.unwrap(),
            lp.fragment.unwrap(),
        );
        assert!(got.is_none(), "one fragment of many cannot complete");

        // Feed an unrelated group. The table is nowhere near
        // MAX_PENDING_PACKETS, so the full-table purge path never runs.
        let other = fragment_packet(&data, 200, 10_000);
        let lp2 = crate::lp::LpPacket::decode(other[0].clone()).unwrap();
        buf.process(
            0,
            base_seq(&lp2),
            lp2.frag_index.unwrap(),
            lp2.frag_count.unwrap(),
            lp2.fragment.unwrap(),
        );

        assert_eq!(
            buf.pending_count(),
            2,
            "both groups still held: process() does not sweep"
        );
        assert_eq!(
            buf.stats().timed_out,
            0,
            "timed_out stays 0 without a sweep -- the timeout is inert"
        );

        // Only an explicit sweep expires them and moves the counters.
        buf.purge_expired();
        assert_eq!(buf.pending_count(), 0);
        assert_eq!(buf.stats().timed_out, 2, "both groups counted as timed out");
        assert_eq!(
            buf.stats().fragments_wasted,
            2,
            "one received fragment per abandoned group is wasted airtime"
        );
    }

    #[test]
    fn each_fragment_within_mtu() {
        let data: Vec<u8> = (0..5000).map(|i| (i % 256) as u8).collect();
        let mtu = 500;
        let frags = fragment_packet(&data, mtu, 0);
        for (i, frag) in frags.iter().enumerate() {
            assert!(
                frag.len() <= mtu,
                "fragment {i} is {} bytes, exceeds MTU {mtu}",
                frag.len()
            );
        }
    }

    /// `ReassemblyBuffer` caps the number of concurrent partial-reassembly
    /// groups so a peer feeding never-completing first-fragments cannot
    /// inflate memory between `purge_expired` ticks.
    #[test]
    fn b10_reassembly_buffer_caps_pending_groups() {
        let mut buf = ReassemblyBuffer::default();

        let overflow = (MAX_PENDING_PACKETS as u64) + 64;
        for seq in 0..overflow {
            let _ = buf.process(1, seq, 0, 2, Bytes::from_static(&[0xAB]));
        }

        assert!(
            buf.pending_count() <= MAX_PENDING_PACKETS,
            "pending buffer must not exceed cap (got {}, cap {})",
            buf.pending_count(),
            MAX_PENDING_PACKETS,
        );
    }
}

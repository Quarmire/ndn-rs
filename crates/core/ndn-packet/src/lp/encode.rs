use bytes::Bytes;
use ndn_tlv::{TlvWriter, varu64_size};

use super::{CachePolicyType, LpHeaders, is_lp_packet, nni};
use crate::tlv_type;

#[inline]
fn tlv_len(typ: u64, val_len: usize) -> usize {
    varu64_size(typ) + varu64_size(val_len as u64) + val_len
}

#[inline]
fn begin_lp(inner_len: usize) -> TlvWriter {
    let mut w = TlvWriter::with_capacity(tlv_len(tlv_type::LP_PACKET, inner_len));
    w.write_varu64(tlv_type::LP_PACKET);
    w.write_varu64(inner_len as u64);
    w
}

pub fn encode_lp_nack(reason: crate::nack::NackReason, interest_wire: &[u8]) -> Bytes {
    encode_lp_nack_with_pit_token(reason, interest_wire, None)
}

/// Encode an LP-framed Nack with an optional `PitToken` header echoed back
/// to the consumer (the forwarder MUST echo the upstream `PitToken` on the
/// return path). Headers are written in ascending TLV-TYPE order per
/// NDNLPv2 §3: PitToken (0x62) before Nack (0x0320), then Fragment (0x50)
/// as the terminator.
pub fn encode_lp_nack_with_pit_token(
    reason: crate::nack::NackReason,
    interest_wire: &[u8],
    pit_token: Option<&[u8]>,
) -> Bytes {
    let (reason_buf, reason_len) = nni(reason.code());
    let nack_inner = tlv_len(tlv_type::NACK_REASON, reason_len);
    let mut inner_len =
        tlv_len(tlv_type::NACK, nack_inner) + tlv_len(tlv_type::LP_FRAGMENT, interest_wire.len());
    if let Some(token) = pit_token {
        inner_len += tlv_len(tlv_type::LP_PIT_TOKEN, token.len());
    }
    let mut w = begin_lp(inner_len);
    if let Some(token) = pit_token {
        w.write_tlv(tlv_type::LP_PIT_TOKEN, token);
    }
    w.write_varu64(tlv_type::NACK);
    w.write_varu64(nack_inner as u64);
    w.write_tlv(tlv_type::NACK_REASON, &reason_buf[..reason_len]);
    w.write_tlv(tlv_type::LP_FRAGMENT, interest_wire);
    w.finish()
}

/// Wrap a bare Interest or Data in a minimal LpPacket. Returns unchanged
/// if already an LpPacket.
pub fn encode_lp_packet(packet: &[u8]) -> Bytes {
    if is_lp_packet(packet) {
        return Bytes::copy_from_slice(packet);
    }
    let inner_len = tlv_len(tlv_type::LP_FRAGMENT, packet.len());
    let mut w = begin_lp(inner_len);
    w.write_tlv(tlv_type::LP_FRAGMENT, packet);
    w.finish()
}

/// Like [`encode_lp_packet`], but returns `packet.clone()` (zero-copy) when
/// `packet` is already LP-framed.
pub fn encode_lp_packet_bytes(packet: &Bytes) -> Bytes {
    if is_lp_packet(packet) {
        return packet.clone();
    }
    encode_lp_packet(packet)
}

/// Encode an NDNLPv2 reliability-tracked LP packet. Every reliability frame
/// carries a per-LP `TxSequence` (0x0348); fragments additionally share a
/// `Sequence` (0x51) plus `FragIndex` / `FragCount`. Acks reference peer
/// `TxSequence` values. `frag_info` is `Some((seq, idx, count))` for
/// fragments, `None` otherwise.
pub fn encode_lp_reliable(
    fragment: &[u8],
    tx_sequence: u64,
    frag_info: Option<(u64, u64, u64)>,
    acks: &[u64],
) -> Bytes {
    let (tx_buf, tx_len) = nni(tx_sequence);
    let mut inner_len =
        tlv_len(tlv_type::LP_TX_SEQUENCE, tx_len) + tlv_len(tlv_type::LP_FRAGMENT, fragment.len());
    let frag_encoded = frag_info.map(|(seq, idx, count)| {
        let (idx_buf, idx_len) = nni(idx);
        let (cnt_buf, cnt_len) = nni(count);
        inner_len += tlv_len(tlv_type::LP_SEQUENCE, 8)
            + tlv_len(tlv_type::LP_FRAG_INDEX, idx_len)
            + tlv_len(tlv_type::LP_FRAG_COUNT, cnt_len);
        (seq.to_be_bytes(), idx_buf, idx_len, cnt_buf, cnt_len)
    });
    for &ack in acks {
        let (_, ack_len) = nni(ack);
        inner_len += tlv_len(tlv_type::LP_ACK, ack_len);
    }

    let mut w = begin_lp(inner_len);
    // Ascending TLV-TYPE order: Sequence(81), FragIndex(82), FragCount(83),
    // Ack(836), TxSequence(840), Fragment(80) at end.
    if let Some((seq_bytes, idx_buf, idx_len, cnt_buf, cnt_len)) = frag_encoded {
        // NDNLPv2 §6.3: Sequence/FragIndex/FragCount MUST be exactly
        // 8-byte NonNegativeInteger (NFD rejects shorter encodings).
        w.write_tlv(tlv_type::LP_SEQUENCE, &seq_bytes);
        w.write_tlv(tlv_type::LP_FRAG_INDEX, &idx_buf[..idx_len]);
        w.write_tlv(tlv_type::LP_FRAG_COUNT, &cnt_buf[..cnt_len]);
    }
    for &ack in acks {
        let (buf, len) = nni(ack);
        w.write_tlv(tlv_type::LP_ACK, &buf[..len]);
    }
    w.write_tlv(tlv_type::LP_TX_SEQUENCE, &tx_buf[..tx_len]);
    w.write_tlv(tlv_type::LP_FRAGMENT, fragment);
    w.finish()
}

pub fn encode_lp_acks(acks: &[u64]) -> Bytes {
    let mut inner_len = 0usize;
    for &ack in acks {
        let (_, len) = nni(ack);
        inner_len += tlv_len(tlv_type::LP_ACK, len);
    }
    let mut w = begin_lp(inner_len);
    for &ack in acks {
        let (buf, len) = nni(ack);
        w.write_tlv(tlv_type::LP_ACK, &buf[..len]);
    }
    w.finish()
}

/// LP header fields are written in increasing TLV-TYPE order per spec.
pub fn encode_lp_with_headers(fragment: &[u8], headers: &LpHeaders) -> Bytes {
    let mut inner_len = tlv_len(tlv_type::LP_FRAGMENT, fragment.len());
    if let Some(ref token) = headers.pit_token {
        inner_len += tlv_len(tlv_type::LP_PIT_TOKEN, token.len());
    }
    let incoming = headers.incoming_face_id.map(|id| {
        let pair = nni(id);
        inner_len += tlv_len(tlv_type::LP_INCOMING_FACE_ID, pair.1);
        pair
    });
    let next_hop = headers.next_hop_face_id.map(|id| {
        let pair = nni(id);
        inner_len += tlv_len(tlv_type::LP_NEXT_HOP_FACE_ID, pair.1);
        pair
    });
    let cache_policy = headers.cache_policy.as_ref().map(|cp| {
        let code = match cp {
            CachePolicyType::NoCache => 1u64,
            CachePolicyType::Other(c) => *c,
        };
        let (buf, len) = nni(code);
        let cp_inner = tlv_len(tlv_type::LP_CACHE_POLICY_TYPE, len);
        inner_len += tlv_len(tlv_type::LP_CACHE_POLICY, cp_inner);
        (buf, len, cp_inner)
    });
    let congestion = headers.congestion_mark.map(|mark| {
        let pair = nni(mark);
        inner_len += tlv_len(tlv_type::LP_CONGESTION_MARK, pair.1);
        pair
    });
    if let Some(ref pa) = headers.prefix_announcement {
        inner_len += tlv_len(tlv_type::LP_PREFIX_ANNOUNCEMENT, pa.len());
    }
    let side_route = headers.side_route.map(|route| {
        let v = route.to_value();
        inner_len += tlv_len(tlv_type::LP_SIDE_ROUTE, v.len());
        v
    });
    if headers.private_answer {
        inner_len += tlv_len(tlv_type::LP_PRIVATE_ANSWER, 0);
    }

    let mut w = begin_lp(inner_len);
    if let Some(ref token) = headers.pit_token {
        w.write_tlv(tlv_type::LP_PIT_TOKEN, token);
    }
    if let Some((buf, len)) = incoming {
        w.write_tlv(tlv_type::LP_INCOMING_FACE_ID, &buf[..len]);
    }
    if let Some((buf, len)) = next_hop {
        w.write_tlv(tlv_type::LP_NEXT_HOP_FACE_ID, &buf[..len]);
    }
    if let Some((buf, len, cp_inner)) = cache_policy {
        w.write_varu64(tlv_type::LP_CACHE_POLICY);
        w.write_varu64(cp_inner as u64);
        w.write_tlv(tlv_type::LP_CACHE_POLICY_TYPE, &buf[..len]);
    }
    if let Some((buf, len)) = congestion {
        w.write_tlv(tlv_type::LP_CONGESTION_MARK, &buf[..len]);
    }
    if let Some(ref pa) = headers.prefix_announcement {
        w.write_tlv(tlv_type::LP_PREFIX_ANNOUNCEMENT, pa);
    }
    if let Some(val) = side_route {
        w.write_tlv(tlv_type::LP_SIDE_ROUTE, &val);
    }
    if headers.private_answer {
        w.write_tlv(tlv_type::LP_PRIVATE_ANSWER, &[]);
    }
    w.write_tlv(tlv_type::LP_FRAGMENT, fragment);
    w.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encode::encode_interest;
    use crate::lp::{LpPacket, is_lp_packet};
    use crate::nack::NackReason;
    use crate::{Interest, Name, NameComponent};
    use bytes::Bytes;

    fn name(comps: &[&[u8]]) -> Name {
        Name::from_components(
            comps
                .iter()
                .map(|c| NameComponent::generic(Bytes::copy_from_slice(c))),
        )
    }

    #[test]
    fn is_lp_packet_checks_first_byte() {
        assert!(is_lp_packet(&[0x64, 0x00]));
        assert!(!is_lp_packet(&[0x05, 0x00]));
        assert!(!is_lp_packet(&[]));
    }

    #[test]
    fn encode_lp_packet_wraps_bare_interest() {
        let n = name(&[b"test"]);
        let interest_wire = encode_interest(&n, None);

        let lp_wire = encode_lp_packet(&interest_wire);
        assert!(is_lp_packet(&lp_wire));

        let lp = LpPacket::decode(lp_wire).unwrap();
        assert!(lp.nack.is_none());
        let interest = Interest::decode(lp.fragment.unwrap()).unwrap();
        assert_eq!(*interest.name, n);
    }

    #[test]
    fn encode_lp_with_headers_round_trips_prefix_announcement() {
        let pa = crate::PrefixAnnouncement::data_builder(
            &crate::name!("/home/bob"),
            1,
            core::time::Duration::from_secs(600),
        )
        .sign_digest_sha256();
        let data = crate::encode::DataBuilder::new(crate::name!("/home/bob/x"), b"hi")
            .sign_digest_sha256();
        let headers = LpHeaders {
            pit_token: Some(Bytes::from_static(&[1, 2, 3, 4])),
            congestion_mark: Some(1),
            prefix_announcement: Some(pa.clone()),
            ..Default::default()
        };
        let lp_wire = encode_lp_with_headers(&data, &headers);
        let lp = LpPacket::decode(lp_wire).unwrap();
        assert_eq!(lp.pit_token.as_deref(), Some(&[1, 2, 3, 4][..]));
        assert_eq!(lp.congestion_mark, Some(1));
        assert_eq!(lp.prefix_announcement.as_ref(), Some(&pa));
        assert_eq!(lp.fragment.as_ref(), Some(&data));
    }

    #[test]
    fn encode_lp_packet_passthrough_existing_lp() {
        let n = name(&[b"test"]);
        let interest_wire = encode_interest(&n, None);
        let lp_wire = encode_lp_nack(NackReason::NoRoute, &interest_wire);

        let rewrapped = encode_lp_packet(&lp_wire);
        assert_eq!(rewrapped, lp_wire);
    }

    /// `encode_lp_nack_with_pit_token` echoes the upstream `PitToken` header.
    #[test]
    fn d07_encode_lp_nack_with_pit_token_emits_token() {
        let n = name(&[b"test"]);
        let interest_wire = encode_interest(&n, None);
        let token: &[u8] = &[0xDE, 0xAD, 0xBE, 0xEF];
        let lp_wire =
            encode_lp_nack_with_pit_token(NackReason::NoRoute, &interest_wire, Some(token));

        let lp = LpPacket::decode(lp_wire).expect("LpPacket must decode");
        assert_eq!(
            lp.nack.and_then(|header| header.reason),
            Some(NackReason::NoRoute),
            "Nack reason must round-trip"
        );
        assert_eq!(
            lp.pit_token.as_deref(),
            Some(token),
            "PitToken bytes must round-trip exactly"
        );
    }

    /// Plain `encode_lp_nack` omits the PitToken header.
    #[test]
    fn d07_encode_lp_nack_omits_pit_token_when_absent() {
        let n = name(&[b"test"]);
        let interest_wire = encode_interest(&n, None);
        let lp_wire = encode_lp_nack(NackReason::NoRoute, &interest_wire);
        let lp = LpPacket::decode(lp_wire).expect("LpPacket must decode");
        assert!(lp.pit_token.is_none());
        assert_eq!(
            lp.nack.and_then(|header| header.reason),
            Some(NackReason::NoRoute)
        );
    }

    /// `encode_lp_reliable` must emit `TxSequence` (0x0348) for per-link
    /// reliability tracking, not `Sequence` (0x51, reserved for fragmentation).
    #[test]
    fn b01_b09_reliable_wire_uses_tx_sequence() {
        let wire = encode_lp_reliable(&[0x05, 0x00], 7, None, &[]);
        let needle: &[u8] = &[0xFD, 0x03, 0x48];
        let found = wire.windows(needle.len()).any(|w| w == needle);
        assert!(
            found,
            "encode_lp_reliable must emit TxSequence (TLV-TYPE 0x0348). Wire bytes: {wire:02x?}"
        );
    }
}

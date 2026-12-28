//! The octets of the suspect marks and of the first-verified records
//! ([`SuspectStore`](crate::SuspectStore)), for whoever keeps them: local
//! only, never on the wire, using no TLV number of their own. Integers are
//! big-endian.
//!
//! - The marks: repeated `Name TLV ‖ since_ms u64 ‖ seq u64 ‖ count u8 ‖
//!   32·count`.
//! - A record: `Name TLV ‖ implicit 32 ‖ signed 32 ‖ key_digest 32 ‖ at_ms
//!   u64 ‖ seq u64`.

use bytes::Bytes;
use ndn_packet::Name;

use crate::{FirstVerified, MarkEntry};

/// Octets of a record after its name.
pub const RECORD_TAIL: usize = 32 * 3 + 8 + 8;

/// The length of the TLV at the start of `buf` (type, length and value),
/// if it is whole.
pub fn tlv_len(buf: &[u8]) -> Option<usize> {
    fn var(buf: &[u8], at: usize) -> Option<(u64, usize)> {
        let first = *buf.get(at)?;
        let width = match first {
            0..=252 => return Some((u64::from(first), 1)),
            253 => 2,
            254 => 4,
            255 => 8,
        };
        let bytes = buf.get(at + 1..at + 1 + width)?;
        let v = bytes.iter().fold(0u64, |v, b| (v << 8) | u64::from(*b));
        Some((v, 1 + width))
    }
    let (_, t) = var(buf, 0)?;
    let (len, l) = var(buf, t)?;
    let total = (t + l).checked_add(usize::try_from(len).ok()?)?;
    (total <= buf.len()).then_some(total)
}

/// The Name TLV at the start of `buf` and its length.
pub fn take_name(buf: &[u8]) -> Option<(Name, usize)> {
    let len = tlv_len(buf)?;
    let name = Name::decode_from_tlv(Bytes::copy_from_slice(&buf[..len])).ok()?;
    Some((name, len))
}

fn u64_at(buf: &[u8], at: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[at..at + 8]);
    u64::from_be_bytes(b)
}

fn arr32(buf: &[u8], at: usize) -> [u8; 32] {
    let mut a = [0u8; 32];
    a.copy_from_slice(&buf[at..at + 32]);
    a
}

/// `marks` as octets.
pub fn encode_marks(marks: &[MarkEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for m in marks {
        out.extend_from_slice(&m.key.encode_to_tlv());
        out.extend_from_slice(&m.since_ms.to_be_bytes());
        out.extend_from_slice(&m.seq.to_be_bytes());
        // A key has a handful of certificates; past 255 the rest are not kept.
        let keys = &m.public_keys[..m.public_keys.len().min(255)];
        out.push(keys.len() as u8);
        for k in keys {
            out.extend_from_slice(k);
        }
    }
    out
}

/// The marks `buf` holds; `None` when it is not whole marks.
pub fn decode_marks(mut buf: &[u8]) -> Option<Vec<MarkEntry>> {
    let mut marks = Vec::new();
    while !buf.is_empty() {
        let (key, n) = take_name(buf)?;
        let rest = &buf[n..];
        if rest.len() < 17 {
            return None;
        }
        let count = usize::from(rest[16]);
        let end = 17 + 32 * count;
        if rest.len() < end {
            return None;
        }
        marks.push(MarkEntry {
            key,
            since_ms: u64_at(rest, 0),
            seq: u64_at(rest, 8),
            public_keys: (0..count).map(|i| arr32(rest, 17 + 32 * i)).collect(),
        });
        buf = &rest[end..];
    }
    Some(marks)
}

/// `rec` as octets.
pub fn encode_record(rec: &FirstVerified) -> Vec<u8> {
    let mut out = rec.name.encode_to_tlv().to_vec();
    out.extend_from_slice(&rec.implicit_digest);
    out.extend_from_slice(&rec.signed_digest);
    out.extend_from_slice(&rec.key_digest);
    out.extend_from_slice(&rec.at_ms.to_be_bytes());
    out.extend_from_slice(&rec.seq.to_be_bytes());
    out
}

/// The record at the start of `buf` and its length.
pub fn take_record(buf: &[u8]) -> Option<(FirstVerified, usize)> {
    let (name, n) = take_name(buf)?;
    let rest = buf.get(n..n + RECORD_TAIL)?;
    Some((
        FirstVerified {
            name,
            implicit_digest: arr32(rest, 0),
            signed_digest: arr32(rest, 32),
            key_digest: arr32(rest, 64),
            at_ms: u64_at(rest, 96),
            seq: u64_at(rest, 104),
        },
        n + RECORD_TAIL,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_tlv_split_anywhere_is_not_whole() {
        let wire = "/a/b".parse::<Name>().unwrap().encode_to_tlv();
        assert_eq!(tlv_len(&wire), Some(wire.len()));
        for cut in 0..wire.len() {
            assert_eq!(tlv_len(&wire[..cut]), None);
        }
    }
}

//! Local records (never served), under `/localhost/ndn-policy/<kind>/<Name TLV>` of the
//! `records` store: `idx` (each held version or tombstone, A4), `vset` (the verified-Name
//! set), `chain` (the per-stream chain index, C3), `held` (a hold ended, D3.9), `flag` and
//! `tainted` (the root report, A2), `done` (a ratify run done for a policy), `cursor` (the
//! `Objects::admitted_since` position indexed).

use bytes::Bytes;
use ndn_packet::{Name, NameComponent};
use ndn_refusal::Refused;
use ndn_signer::StreamKey;
use ndn_sync::DataStore;
use ndn_tlv::{TlvReader, TlvWriter};

use crate::refusal;
use crate::trust::Signer;

/// `/localhost/ndn-policy/<kind>[/<Name TLV>]`.
pub(crate) fn key(kind: &'static str, of: Option<&Name>) -> Name {
    let mut n = Name::root()
        .append("localhost")
        .append("ndn-policy")
        .append(kind);
    if let Some(of) = of {
        n = n.append_component(NameComponent::generic(of.encode_to_tlv()));
    }
    n
}

/// Every record of `kind`: (the Name it is keyed by, value).
pub(crate) fn scan(ds: &dyn DataStore, kind: &'static str) -> Result<Vec<(Name, Bytes)>, Refused> {
    let prefix = key(kind, None);
    ds.scan_under(&prefix, 0)
        .into_iter()
        .map(|(k, v)| {
            let c = k.components().get(prefix.len()).cloned();
            let n = c
                .and_then(|c| Name::decode_from_tlv(c.value).ok())
                .ok_or_else(|| refusal::local(format_args!("the record {k} is damaged")))?;
            Ok((n, v))
        })
        .collect()
}

/// A TLV record writer: numbered fields.
pub(crate) struct W(TlvWriter);

impl W {
    pub(crate) fn new() -> W {
        W(TlvWriter::new())
    }
    pub(crate) fn bytes(mut self, t: u64, v: &[u8]) -> W {
        self.0.write_tlv(t, v);
        self
    }
    pub(crate) fn name(self, t: u64, n: &Name) -> W {
        self.bytes(t, &n.encode_to_tlv())
    }
    pub(crate) fn u64(self, t: u64, v: u64) -> W {
        self.bytes(t, &v.to_be_bytes())
    }
    pub(crate) fn finish(self) -> Bytes {
        self.0.finish()
    }
}

/// A TLV record reader: every field, in order.
pub(crate) struct R(pub Vec<(u64, Bytes)>);

impl R {
    pub(crate) fn of(v: &Bytes, what: &Name) -> Result<R, Refused> {
        let mut r = TlvReader::new(v.clone());
        let mut out = Vec::new();
        while !r.is_empty() {
            out.push(
                r.read_tlv()
                    .map_err(|_| refusal::local(format_args!("the record of {what} is damaged")))?,
            );
        }
        Ok(R(out))
    }
    pub(crate) fn all(&self, t: u64) -> impl Iterator<Item = &Bytes> {
        self.0.iter().filter(move |(x, _)| *x == t).map(|(_, v)| v)
    }
    pub(crate) fn one(&self, t: u64) -> Option<&Bytes> {
        self.all(t).next()
    }
    pub(crate) fn name(&self, t: u64) -> Option<Name> {
        self.one(t)
            .and_then(|v| Name::decode_from_tlv(v.clone()).ok())
    }
    pub(crate) fn names(&self, t: u64) -> Vec<Name> {
        self.all(t)
            .filter_map(|v| Name::decode_from_tlv(v.clone()).ok())
            .collect()
    }
    pub(crate) fn u64(&self, t: u64) -> Option<u64> {
        self.one(t)
            .and_then(|v| <[u8; 8]>::try_from(v.as_ref()).ok())
            .map(u64::from_be_bytes)
    }
    pub(crate) fn d32(&self, t: u64) -> Option<[u8; 32]> {
        self.one(t)
            .and_then(|v| <[u8; 32]>::try_from(v.as_ref()).ok())
    }
}

pub(crate) fn signer_w(w: W, s: &Signer) -> W {
    w.name(20, &s.key)
        .bytes(21, &s.key_digest)
        .name(22, &s.device)
        .name(23, &s.person)
        .bytes(24, &[u8::from(s.root)])
}

pub(crate) fn signer_r(r: &R) -> Option<Signer> {
    Some(Signer {
        key: r.name(20)?,
        key_digest: r.d32(21)?,
        device: r.name(22)?,
        person: r.name(23)?,
        root: r.one(24)?.first() == Some(&1),
    })
}

pub(crate) fn stream_w(w: W, t: u64, s: &StreamKey) -> W {
    let mut v = s.key_digest.to_vec();
    v.extend_from_slice(&s.lane.to_be_bytes());
    v.extend_from_slice(&s.pid.encode_to_tlv());
    w.bytes(t, &v)
}

pub(crate) fn stream_r(r: &R, t: u64) -> Option<StreamKey> {
    let v = r.one(t)?;
    if v.len() < 34 {
        return None;
    }
    Some(StreamKey {
        key_digest: v[..32].try_into().ok()?,
        lane: u16::from_be_bytes([v[32], v[33]]),
        pid: Name::decode_from_tlv(v.slice(34..)).ok()?,
    })
}

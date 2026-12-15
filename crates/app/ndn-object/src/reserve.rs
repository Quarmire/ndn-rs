//! Durable WSEQ reservation per stream (`docs/specs/object.md`, Streams; heap §4.5, cut down).
//!
//! A stream is (signer key, policy object prefix, lane). Per stream the store keeps
//! `reserve/<key>/<policy>/<lane>` = `R` (8 octets) and `last/<key>/<policy>/<lane>` = the
//! last position signed and its Name (8 octets ‖ Name TLV; position 0 and the empty Name before
//! the first version). Both are written together, so one without the other is damage.

use std::collections::HashMap;

use bytes::Bytes;
use ndn_packet::{Name, NameComponent};
use ndn_refusal::Refused;
use ndn_sync::{DataStore, StoreOp};

use crate::refusal;
use crate::store::{key, read, tlv_component};

/// One stream of one key.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct StreamId {
    pub policy: Name,
    pub lane: u16,
}

/// The last position of a stream and the version signed there.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Last {
    pub wseq: u64,
    pub name: Option<Name>,
}

fn stream_key(kind: &'static str, signer: &Name, s: &StreamId) -> Name {
    key(
        kind,
        [
            tlv_component(signer),
            tlv_component(&s.policy),
            NameComponent::generic(Bytes::copy_from_slice(&s.lane.to_be_bytes())),
        ],
    )
}

/// The `clean` record: written by `close`, removed before the next signature.
pub(crate) fn clean_key() -> Name {
    key("clean", [])
}

/// Whether the store holds a `clean` record (an unreadable one is `FixLocal` 1).
pub(crate) fn read_clean(ds: &dyn DataStore) -> Result<bool, Refused> {
    Ok(read(ds, &clean_key(), "clean record", |v| {
        (v.as_ref() == [1]).then_some(())
    })?
    .is_some())
}

/// The writes of a stream's `R` and `last`.
pub(crate) fn write_ops(signer: &Name, s: &StreamId, r: u64, last: &Last) -> [StoreOp; 2] {
    let mut l = last.wseq.to_be_bytes().to_vec();
    l.extend_from_slice(&last.name.clone().unwrap_or_else(Name::root).encode_to_tlv());
    [
        StoreOp::Insert(
            stream_key("reserve", signer, s),
            Bytes::copy_from_slice(&r.to_be_bytes()),
        ),
        StoreOp::Insert(stream_key("last", signer, s), Bytes::from(l)),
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

/// The stream a record key names, below `prefix`.
fn parse_stream(prefix: &Name, k: &Name) -> Option<StreamId> {
    let rest = k.components().get(prefix.len()..)?;
    let [policy, lane] = rest else {
        return None;
    };
    let policy = Name::decode_from_tlv(policy.value.clone()).ok()?;
    let lane = u16::from_be_bytes(lane.value.as_ref().try_into().ok()?);
    Some(StreamId { policy, lane })
}

/// Every stream of `signer`: its `R` and `last`. Damage, or one record without the other, is
/// `FixLocal` 1 naming the key.
pub(crate) fn load(
    ds: &dyn DataStore,
    signer: &Name,
) -> Result<HashMap<StreamId, (u64, Last)>, Refused> {
    let mut out = HashMap::new();
    for kind in ["reserve", "last"] {
        let prefix = key(kind, [tlv_component(signer)]);
        for (k, _) in ds.scan_under(&prefix, 0) {
            let s = parse_stream(&prefix, &k)
                .ok_or_else(|| refusal::corrupt(&k, "stream record key"))?;
            let rec = read_stream(ds, signer, &s)?
                .ok_or_else(|| refusal::corrupt(&k, "stream record listed but not readable"))?;
            out.insert(s, rec);
        }
    }
    Ok(out)
}

/// The `R` and `last` of one stream, read by key (a scan is only ever a hint): `None` when
/// neither is held; one without the other, or either unreadable, is `FixLocal` 1.
pub(crate) fn read_stream(
    ds: &dyn DataStore,
    signer: &Name,
    s: &StreamId,
) -> Result<Option<(u64, Last)>, Refused> {
    let rk = stream_key("reserve", signer, s);
    let lk = stream_key("last", signer, s);
    let r = read(ds, &rk, "reservation", |v| {
        Some(u64::from_be_bytes(v.as_ref().try_into().ok()?))
    })?;
    let l = read(ds, &lk, "last-version record", decode_last)?;
    match (r, l) {
        (Some(r), Some(l)) => Ok(Some((r, l))),
        (None, None) => Ok(None),
        (Some(_), None) => Err(refusal::corrupt(
            &lk,
            "missing last-version record beside a reservation",
        )),
        (None, Some(_)) => Err(refusal::corrupt(
            &rk,
            "missing reservation beside a last-version record",
        )),
    }
}

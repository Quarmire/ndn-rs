//! Cuts (§4.2): what a removal or revocation keeps of a stream (C1), the tips a set of
//! kept versions makes (heap `revocation.rs:65–80, 231–237`, `tip_of`), and fitting a
//! removal's cuts into the wire (C4).

use std::collections::{BTreeMap, HashSet};

use ndn_object::{KIND_DATA_MIN, Objects, envelope};
use ndn_packet::Name;
use ndn_security::{Candidate, signed_region_digest};
use ndn_signer::StreamKey;

use crate::policy::bare;
use crate::wire::{CUTS_MAX, Cut, TIPS_MAX, Tip};

/// What bounds a removal cut (heap `revocation.rs:65`): keep only versions at or below
/// `upto` for their stream (a stream it does not name keeps nothing) and, with
/// `held_before_ms`, only those stage 1c first verified before it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CutBound {
    pub held_before_ms: Option<u64>,
    pub upto: Vec<(StreamKey, u64)>,
}

/// A removal's cuts, the streams dropped to fit the wire (refused, fail-closed), and what may
/// count and is not kept: held versions still `Unproven` or waiting for a certificate, those a
/// bound by time leaves out only because this device has no record of when they came, and the
/// Names, not held here, that kept versions name by `O_WPREV`. Show both before the owner signs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RemovalCut {
    pub cuts: Vec<Cut>,
    pub dropped: Vec<StreamKey>,
    pub left_out: Vec<Name>,
}

/// A kept version: its stream position, Name, signed-region digest and `WPREV`.
#[derive(Clone, Debug)]
pub(crate) struct Kept {
    pub stream: StreamKey,
    pub wseq: u64,
    pub name: Name,
    pub signed_digest: [u8; 32],
    pub wprev: Option<Name>,
}

/// Per stream: the kept versions no other kept version names by `WPREV` are tips; the runs
/// are [1, tip] coalesced.
pub(crate) fn cuts_from(kept: Vec<Kept>) -> Vec<Cut> {
    let mut by: BTreeMap<StreamKey, Vec<Kept>> = BTreeMap::new();
    for k in kept {
        by.entry(k.stream.clone()).or_default().push(k);
    }
    by.into_iter()
        .map(|(stream, ks)| {
            let named: HashSet<&Name> = ks.iter().filter_map(|k| k.wprev.as_ref()).collect();
            let mut tips: Vec<Tip> = ks
                .iter()
                .filter(|k| !named.contains(&k.name))
                .map(|k| Tip {
                    wseq: k.wseq,
                    name: k.name.clone(),
                    signed_digest: k.signed_digest,
                })
                .collect();
            tips.sort();
            tips.dedup();
            let top = tips.iter().map(|t| t.wseq).max().unwrap_or(0);
            Cut {
                stream,
                runs: if top == 0 { Vec::new() } else { vec![(1, top)] },
                tips,
            }
        })
        .filter(|c| !c.tips.is_empty())
        .collect()
}

/// K2's cuts from stage 1c candidates: those held as data-kind envelopes grouped by stream
/// (tips and runs as [`cuts_from`]); non-`OBJECT` candidates go to `exact`; `pol`, `acl`,
/// `key` and `cap` candidates go nowhere (D3.9).
pub(crate) fn cuts_of(
    objects: &Objects,
    cands: &[Candidate],
    key_digest: &[u8; 32],
) -> (Vec<Cut>, Vec<Name>) {
    let mut kept = Vec::new();
    let mut exact = Vec::new();
    for c in cands.iter().filter(|c| c.key_digest == *key_digest) {
        // An owner's kinds go nowhere, whatever they hold: they are not read.
        if ndn_object::VersionName::parse(bare(&c.full_name)).is_ok_and(|v| v.keyword() != b"obj") {
            continue;
        }
        let Ok(Some(wire)) = objects.store().fetch(&c.full_name) else {
            continue;
        };
        match envelope(&wire) {
            Ok(e) if e.kind >= KIND_DATA_MIN => {
                let Some(pid) = e
                    .policy
                    .as_ref()
                    .and_then(|p| ndn_object::VersionName::parse(p.clone()).ok())
                    .map(|p| p.pid())
                else {
                    continue;
                };
                let signed = ndn_packet::Data::decode(wire.clone())
                    .map(|d| signed_region_digest(&d))
                    .unwrap_or(c.signed_digest);
                kept.push(Kept {
                    stream: StreamKey {
                        key_digest: e.signer,
                        pid,
                        lane: e.lane,
                    },
                    wseq: e.seq,
                    name: e.name.name().clone(),
                    signed_digest: signed,
                    wprev: e.wprev,
                });
            }
            Ok(_) => {}
            Err(_) => exact.push(c.full_name.clone()),
        }
    }
    (cuts_from(kept), exact)
}

/// Fit `cuts` into `room` octets and the wire bounds (C4): tips are dropped lowest `WSEQ`
/// first (a cut keeps at least one), then whole streams lowest first; what is dropped is
/// named.
pub(crate) fn fit(mut cuts: Vec<Cut>, room: usize) -> RemovalCut {
    cuts.sort_by(|a, b| a.stream.cmp(&b.stream));
    let mut dropped = Vec::new();
    for c in &mut cuts {
        while c.tips.len() > TIPS_MAX {
            c.tips.remove(0);
        }
        reruns(c);
    }
    let size = |cs: &[Cut]| cs.iter().map(Cut::wire_len).sum::<usize>();
    while size(&cuts) > room {
        // The lowest tip among cuts that keep more than one.
        let low = cuts
            .iter()
            .enumerate()
            .filter(|(_, c)| c.tips.len() > 1)
            .min_by_key(|(_, c)| c.tips[0].wseq)
            .map(|(i, _)| i);
        match low {
            Some(i) => {
                cuts[i].tips.remove(0);
                reruns(&mut cuts[i]);
            }
            None => dropped.push(cuts.remove(0).stream),
        }
    }
    while cuts.len() > CUTS_MAX {
        dropped.push(cuts.remove(0).stream);
    }
    RemovalCut {
        cuts,
        dropped,
        left_out: Vec::new(),
    }
}

/// The runs [1, highest tip] of a cut's tips (sorted by `WSEQ`).
fn reruns(c: &mut Cut) {
    c.tips.sort();
    let top = c.tips.iter().map(|t| t.wseq).max().unwrap_or(0);
    c.runs = if top == 0 { Vec::new() } else { vec![(1, top)] };
}

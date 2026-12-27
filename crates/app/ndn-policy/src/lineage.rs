//! Policy content rules (D3.4, D3.5, S3, A4): what a version carries from its parents, how a
//! readmit lifts, and the union a merge or a checkpoint carries. Pure functions of bodies:
//! authority never walks ancestors (A1).

use std::collections::{BTreeMap, BTreeSet};

use ndn_packet::Name;
use ndn_refusal::Refused;

use crate::refusal::{dropped, malformed};
use crate::wire::{
    Checkpoint, FROM_MAX, FromPos, Keep, POLICY_CORE_MAX, PolicyBody, READMITS_MAX, REMOVES_MAX,
    Readmit, Removal, WRITERS_MAX,
};

/// P1's bound: the `O_PARENT` steps a superseding list version may be from each list it
/// supersedes.
pub(crate) const SUPERSEDE_STEPS: usize = 64;

/// A stream of a policy's writers, as `FROM` names it: (key digest, lane).
pub(crate) type Lane = ([u8; 32], u16);

/// The `FROM` of readmit `r` for `lane` in D3.5's order: given, or absent: +∞ on a stream
/// one of the entry's cuts names, 1 on any other.
pub(crate) fn from_of(r: &Readmit, e: &Removal, lane: Lane) -> u64 {
    match r.from.iter().find(|f| (f.key_digest, f.lane) == lane) {
        Some(f) => f.wseq,
        None if e
            .cuts
            .iter()
            .any(|c| (c.stream.key_digest, c.stream.lane) == lane) =>
        {
            u64::MAX
        }
        None => 1,
    }
}

/// Every stream `r` or `e` names.
fn lanes(r: &Readmit, e: &Removal) -> BTreeSet<Lane> {
    r.from
        .iter()
        .map(|f| (f.key_digest, f.lane))
        .chain(e.cuts.iter().map(|c| (c.stream.key_digest, c.stream.lane)))
        .collect()
}

/// Whether `h`'s readmit of `e` lifts a version at (`lane`, `wseq`) (S3).
pub(crate) fn lifts(h: &PolicyBody, e: &Removal, lane: Lane, wseq: u64) -> bool {
    h.readmit_of(e).is_some_and(|r| wseq >= from_of(r, e, lane))
}

/// D3.4/D3.5 of `child` against one held parent signed by an unrevoked owner key: the
/// parent's removal entries carried byte-identical, its writers kept or removed by an
/// unlifted entry, its readmits carried with each `FROM` at or above the parent's.
pub(crate) fn carries(child: &PolicyBody, parent: &PolicyBody) -> Result<(), Refused> {
    for e in &parent.removes {
        if !child.removes.contains(e) {
            return Err(dropped(format_args!(
                "the removal of {} in a parent is not carried byte-identical",
                e.person
            )));
        }
    }
    for w in &parent.writers {
        if !child.writers.contains(w)
            && !child
                .removes
                .iter()
                .any(|e| &e.person == w && !child.lifts(e))
        {
            return Err(dropped(format_args!(
                "the writer {w} of a parent is dropped without a removal entry"
            )));
        }
    }
    for r in &parent.readmits {
        let Some(e) = parent
            .removes
            .iter()
            .find(|e| e.person == r.person && e.rid == r.rid)
        else {
            continue;
        };
        let Some(cr) = child.readmit_of(e) else {
            return Err(dropped(format_args!(
                "the readmit of {} in a parent is not carried",
                r.person
            )));
        };
        if lanes(r, e)
            .union(&lanes(cr, e))
            .any(|&l| from_of(cr, e, l) < from_of(r, e, l))
        {
            return Err(dropped(format_args!(
                "the readmit of {} lowers a parent's FROM",
                r.person
            )));
        }
    }
    Ok(())
}

/// The union `bodies` carry (a merge's or a checkpoint's content, D3.4, D3.9): every
/// removal entry byte-identical (the first body's, where two disagree), every readmit with
/// the highest `FROM` per stream, the writers minus persons with an unlifted entry, the first
/// body's scope, the first `P_ACL` any body names (nothing takes a list away, so a body
/// without one is older or beside it), `P_KEEP` by P2; `checkpoints` as given.
pub(crate) fn union(bodies: &[&PolicyBody], checkpoints: Vec<Checkpoint>) -> PolicyBody {
    let mut removes: BTreeMap<(Name, [u8; 16]), Removal> = BTreeMap::new();
    for b in bodies {
        for e in &b.removes {
            removes
                .entry((e.person.clone(), e.rid))
                .or_insert_with(|| e.clone());
        }
    }
    let mut readmits: BTreeMap<(Name, [u8; 16]), Readmit> = BTreeMap::new();
    for b in bodies {
        for r in &b.readmits {
            let k = (r.person.clone(), r.rid);
            let Some(e) = removes.get(&k) else { continue };
            match readmits.get_mut(&k) {
                None => {
                    readmits.insert(k, r.clone());
                }
                Some(m) => {
                    let all = lanes(m, e).union(&lanes(r, e)).copied().collect::<Vec<_>>();
                    let mut from = Vec::new();
                    for l in all {
                        let top = from_of(m, e, l).max(from_of(r, e, l));
                        let cut_named = e
                            .cuts
                            .iter()
                            .any(|c| (c.stream.key_digest, c.stream.lane) == l);
                        if top != u64::MAX && (cut_named || top > 1) {
                            from.push(FromPos {
                                key_digest: l.0,
                                lane: l.1,
                                wseq: top,
                            });
                        }
                    }
                    from.sort();
                    m.from = from;
                }
            }
        }
    }
    let mut out = PolicyBody {
        scope: bodies.first().map(|b| b.scope.clone()).unwrap_or_default(),
        acl: bodies.iter().find_map(|b| b.acl.clone()),
        keep: merge_keep(bodies),
        removes: removes.into_values().collect(),
        readmits: readmits.into_values().collect(),
        checkpoints,
        ..PolicyBody::default()
    };
    let writers: BTreeSet<Name> = bodies
        .iter()
        .flat_map(|b| b.writers.iter().cloned())
        .collect();
    out.writers = writers
        .into_iter()
        .filter(|w| !out.removes.iter().any(|e| &e.person == w && !out.lifts(e)))
        .collect();
    out
}

/// P2: `P_KEEP` of a merge or a checkpoint: disposable only if every body is, `k` the
/// largest, validity the smallest; an absent one counts as k 1, s 600, not disposable.
/// Absent when every body's is.
pub(crate) fn merge_keep(bodies: &[&PolicyBody]) -> Option<Keep> {
    if bodies.iter().all(|b| b.keep.is_none()) {
        return None;
    }
    let absent = Keep {
        k: 1,
        validity_s: 600,
        disposable: false,
    };
    bodies
        .iter()
        .map(|b| b.keep.unwrap_or(absent))
        .reduce(|a, b| Keep {
            k: a.k.max(b.k),
            validity_s: a.validity_s.min(b.validity_s),
            disposable: a.disposable && b.disposable,
        })
}

/// P1's lists `a` must reach from `parents_lists` (the parents' `P_ACL`s, `None` for a
/// parent without one): every named list but `a` itself, which a list supersedes, except
/// when a parent names none (a missing list counts as different, so `a` must then be
/// reached as well).
pub(crate) fn to_reach(a: &Name, parents_lists: &BTreeSet<Option<&Name>>) -> BTreeSet<Name> {
    let mut named: BTreeSet<Name> = parents_lists
        .iter()
        .flatten()
        .map(|n| (*n).clone())
        .collect();
    if !parents_lists.contains(&None) {
        named.remove(a);
    }
    named
}

/// P1: whether list version `a` supersedes every list in `named`: each is reached from `a`
/// through `O_PARENT` edges (one or more) within [`SUPERSEDE_STEPS`]. `parents_of` gives the
/// parents of a held list version of `a`'s list, `None` for anything else, so the walk is
/// local and bounded.
pub(crate) fn supersedes(
    a: &Name,
    named: &BTreeSet<Name>,
    parents_of: impl Fn(&Name) -> Option<Vec<Name>>,
) -> bool {
    let mut left = named.clone();
    let mut seen: BTreeSet<Name> = BTreeSet::new();
    let mut frontier = vec![a.clone()];
    for _ in 0..SUPERSEDE_STEPS {
        let mut next = Vec::new();
        for x in &frontier {
            for q in parents_of(x).into_iter().flatten() {
                if seen.insert(q.clone()) {
                    left.remove(&q);
                    next.push(q);
                }
            }
        }
        if left.is_empty() || next.is_empty() {
            break;
        }
        frontier = next;
    }
    left.is_empty()
}

/// Whether a version with `b` fits the per-version bounds (A4), each readmit's `FROM`
/// list (≤ 256) included.
pub(crate) fn fits(b: &PolicyBody) -> bool {
    b.removes.len() <= REMOVES_MAX
        && b.readmits.len() <= READMITS_MAX
        && b.readmits.iter().all(|r| r.from.len() <= FROM_MAX)
        && b.writers.len() <= WRITERS_MAX
        && b.core_len() <= POLICY_CORE_MAX
}

/// What `ratify` checks before it signs a version with body `u` (§13.3: it refuses locally
/// what `judge` would refuse): `u` fits (else `FixRequest` 36) and carries every parent
/// signed by an unrevoked key, `unrevoked` (D3.4, else `FixRequest` 34).
pub(crate) fn restates(u: &PolicyBody, unrevoked: &[&PolicyBody]) -> Result<(), Refused> {
    if !fits(u) {
        return Err(malformed(
            "the checkpoint's union is over a per-version bound",
        ));
    }
    unrevoked.iter().try_for_each(|p| carries(u, p))
}

/// Whether `u` carries every removal entry of every source in `sources` byte-identical, a
/// revoked source's too: a source whose entry `union` would drop (a conflicting
/// same-(person, rid) entry) stays apart (build note 2: never dropped).
pub(crate) fn keeps_removals(u: &PolicyBody, sources: &[&PolicyBody]) -> bool {
    sources
        .iter()
        .all(|s| s.removes.iter().all(|e| u.removes.contains(e)))
}

/// What `v` carries that `base` does not: writers added, removal and readmit entries,
/// and scope, `P_ACL` and `P_KEEP` where they differ (the root report and `not_adopted`).
pub(crate) fn beyond(v: &PolicyBody, base: &PolicyBody) -> PolicyBody {
    PolicyBody {
        writers: v
            .writers
            .iter()
            .filter(|w| !base.writers.contains(w))
            .cloned()
            .collect(),
        removes: v
            .removes
            .iter()
            .filter(|e| !base.removes.contains(e))
            .cloned()
            .collect(),
        readmits: v
            .readmits
            .iter()
            .filter(|r| !base.readmits.contains(r))
            .cloned()
            .collect(),
        scope: if v.scope != base.scope {
            v.scope.clone()
        } else {
            Vec::new()
        },
        acl: if v.acl != base.acl {
            v.acl.clone()
        } else {
            None
        },
        keep: if v.keep != base.keep { v.keep } else { None },
        ..PolicyBody::default()
    }
}

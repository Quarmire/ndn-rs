//! One device's notices of one group, as held (`docs/specs/notice.md`, The log): their order,
//! what is missing below the highest, and which of them are live.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use bytes::Bytes;
use ndn_packet::{Data, Name};
use ndn_policy::MayAnnounce;
use ndn_refusal::Refused;
use sha2::{Digest, Sha256};

use crate::refusal::malformed;
use crate::wire::Notice;

/// The most notices kept at one number: two show that the device was restored or its key
/// copied, and more say nothing new.
pub(crate) const COPIES_MAX: usize = 4;
/// Of each gap below a held notice, this many of the highest numbers are asked, and the lowest.
pub(crate) const GAP_WINDOW: u64 = 64;

/// One held notice.
#[derive(Clone, Debug)]
pub(crate) struct Held {
    pub digest: [u8; 32],
    pub prev: Option<[u8; 32]>,
    /// The full names it lists.
    pub names: Vec<Name>,
    /// Its KeyLocator.
    pub key: Name,
}

/// A notice packet read: the notice and how it is held. Its shape only is checked.
pub(crate) fn read(wire: &Bytes) -> Result<(Notice, Held), Refused> {
    let n = Notice::decode(wire)?;
    let key = locator(wire).ok_or_else(|| malformed("its KeyLocator names no key"))?;
    let held = Held {
        digest: Sha256::digest(wire).into(),
        prev: n.prev,
        names: n.names.clone(),
        key,
    };
    Ok((n, held))
}

/// The Name a packet's KeyLocator names.
pub(crate) fn locator(wire: &Bytes) -> Option<Name> {
    let d = Data::decode(wire.clone()).ok()?;
    Some((*d.sig_info()?.key_locator_name()?).clone())
}

/// The implicit digest a full name ends in.
pub(crate) fn digest_of(full: &Name) -> Option<[u8; 32]> {
    full.components().last()?.value.as_ref().try_into().ok()
}

/// What a device's notices say now.
#[derive(Clone, Debug, Default)]
pub(crate) struct Live {
    /// The versions, by implicit digest, its live notices list.
    pub names: HashSet<[u8; 32]>,
    /// Those only its other notices list: a branch its chain left out.
    pub off: HashSet<[u8; 32]>,
    /// Whether every notice of the chain is held, so that `names` is complete.
    pub whole: bool,
    /// The top of the chain, where a notice that follows extends it.
    top: Option<(u64, [u8; 32])>,
}

/// One device's notices of one group.
#[derive(Clone, Debug, Default)]
pub(crate) struct Log {
    at: BTreeMap<u64, Vec<Held>>,
    /// `None` once something moved.
    live: Option<Live>,
}

impl Log {
    /// Take in the held notice `seq`. Whether another one stands at that number.
    pub(crate) fn insert(&mut self, seq: u64, h: Held, may: impl Fn(&Name) -> MayAnnounce) -> bool {
        let here = self.at.entry(seq).or_default();
        if here.iter().any(|x| x.digest == h.digest) {
            return here.len() > 1;
        }
        let forked = !here.is_empty();
        // The next one of a chain known whole: nothing else moves.
        let follows = |l: &Live| {
            l.whole && l.top.map(|(s, _)| s + 1) == Some(seq) && l.top.map(|(_, d)| d) == h.prev
        };
        self.live = self
            .live
            .take()
            .filter(|l| !forked && follows(l) && may(&h.key) == MayAnnounce::Yes)
            .map(|mut l| {
                for d in h.names.iter().filter_map(digest_of) {
                    l.off.remove(&d);
                    l.names.insert(d);
                }
                l.top = Some((seq, h.digest));
                l
            });
        here.push(h);
        forked
    }

    /// Who may announce moved.
    pub(crate) fn stir(&mut self) {
        self.live = None;
    }

    pub(crate) fn holds(&self, seq: u64, digest: &[u8; 32]) -> bool {
        self.find(seq, digest).is_some()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.at.is_empty()
    }

    /// Whether enough notices of keys that may announce, or may yet, are held at `seq`: those a
    /// thief signed with a key revoked since take no place.
    pub(crate) fn full_at(&self, seq: u64, may: impl Fn(&Name) -> MayAnnounce) -> bool {
        self.at.get(&seq).is_some_and(|v| {
            let count = v.iter().filter(|h| may(&h.key) != MayAnnounce::No);
            count.count() >= COPIES_MAX
        })
    }

    fn find(&self, seq: u64, digest: &[u8; 32]) -> Option<&Held> {
        self.at.get(&seq)?.iter().find(|h| h.digest == *digest)
    }

    /// The highest notice of a key that may announce.
    pub(crate) fn highest(&self, may: impl Fn(&Name) -> MayAnnounce) -> Option<(u64, &Held)> {
        self.at.iter().rev().find_map(|(s, v)| {
            v.iter()
                .find(|h| may(&h.key) == MayAnnounce::Yes)
                .map(|h| (*s, h))
        })
    }

    /// What this device's own next notice follows: its highest, or, when none is by a key that
    /// may announce (it has a new key), the last of those without a hole from the first on, so
    /// that a high number the old key's thief signed does not end the count.
    pub(crate) fn end(&self, may: impl Fn(&Name) -> MayAnnounce) -> Option<(u64, [u8; 32])> {
        if let Some((s, h)) = self.highest(may) {
            return Some((s, h.digest));
        }
        self.at
            .iter()
            .zip(1u64..)
            .take_while(|((s, _), i)| *s == i)
            .last()
            .and_then(|((s, v), _)| v.first().map(|h| (*s, h.digest)))
    }

    /// The keys that signed them.
    pub(crate) fn keys(&self) -> BTreeSet<&Name> {
        self.at.values().flatten().map(|h| &h.key).collect()
    }

    /// The highest notice `key` signed.
    pub(crate) fn last_by(&self, key: &Name) -> Option<(u64, [u8; 32])> {
        self.at
            .iter()
            .rev()
            .find_map(|(s, v)| v.iter().find(|h| h.key == *key).map(|h| (*s, h.digest)))
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (u64, &Held)> {
        self.at
            .iter()
            .flat_map(|(s, v)| v.iter().map(move |h| (*s, h)))
    }

    /// The notices missing below a held one, highest first: one a held notice names, by its
    /// digest; of each gap the [`GAP_WINDOW`] highest numbers and the lowest.
    pub(crate) fn missing(
        &self,
        may: impl Fn(&Name) -> MayAnnounce,
    ) -> Vec<(u64, Option<[u8; 32]>)> {
        let mut out = BTreeMap::new();
        for (s, h) in self.iter().filter(|(_, h)| may(&h.key) == MayAnnounce::Yes) {
            if let Some(d) = h.prev
                && !self.holds(s - 1, &d)
            {
                out.insert(s - 1, Some(d));
            }
        }
        let Some((top, _)) = self.highest(may) else {
            return Vec::new();
        };
        let mut below = 0;
        for (&s, _) in self.at.range(..=top) {
            // Missing: below + 1 ..= s - 1.
            let (low, high) = (below + 1, s - 1);
            below = s;
            if low > high {
                continue;
            }
            let from = high.saturating_sub(GAP_WINDOW - 1).max(low);
            for n in std::iter::once(low).chain(from..=high) {
                out.entry(n).or_insert(None);
            }
        }
        out.into_iter().rev().collect()
    }

    /// What its notices say now. Live is what lies on the chain below its highest notice, or,
    /// with several at that number, below where they meet; nothing of a key that may not
    /// announce is.
    pub(crate) fn live(&mut self, may: impl Fn(&Name) -> MayAnnounce) -> &Live {
        let l = match self.live.take() {
            Some(l) => l,
            None => self.trace(may),
        };
        self.live.insert(l)
    }

    fn trace(&self, may: impl Fn(&Name) -> MayAnnounce) -> Live {
        let mut out = Live {
            whole: true,
            ..Live::default()
        };
        let mut on: HashSet<[u8; 32]> = HashSet::new();
        let top = self.at.iter().rev().find_map(|(s, v)| {
            let of: BTreeSet<[u8; 32]> = (v.iter())
                .filter(|h| may(&h.key) == MayAnnounce::Yes)
                .map(|h| h.digest)
                .collect();
            (!of.is_empty()).then_some((*s, of))
        });
        // A key not decided yet: its notices may count, above this chain or on it.
        if self.iter().any(|(_, h)| may(&h.key) == MayAnnounce::NotYet) {
            out.whole = false;
        }
        if let Some((mut seq, mut cur)) = top {
            if let Some(d) = cur.first().filter(|_| cur.len() == 1) {
                out.top = Some((seq, *d));
            }
            // Down to where they meet.
            while cur.len() > 1 {
                let mut next = BTreeSet::new();
                for h in cur.iter().filter_map(|d| self.find(seq, d)) {
                    next.extend(h.prev);
                }
                seq -= 1;
                if next.iter().any(|d| !self.holds(seq, d)) {
                    out.whole = false;
                    next.clear();
                }
                cur = next;
            }
            let mut at = cur.first().and_then(|d| self.find(seq, d));
            while let Some(h) = at.filter(|h| may(&h.key) == MayAnnounce::Yes) {
                on.insert(h.digest);
                out.names.extend(h.names.iter().filter_map(digest_of));
                let Some(prev) = h.prev else { break };
                seq -= 1;
                at = self.find(seq, &prev);
                out.whole &= at.is_some();
            }
        }
        for (_, h) in self.iter() {
            if !on.contains(&h.digest) && may(&h.key) == MayAnnounce::Yes {
                let off = h.names.iter().filter_map(digest_of);
                out.off.extend(off.filter(|d| !out.names.contains(d)));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held(d: u8, prev: Option<u8>, names: &[u8]) -> Held {
        Held {
            digest: [d; 32],
            prev: prev.map(|p| [p; 32]),
            names: names
                .iter()
                .map(|n| Name::root().append_implicit_digest([*n; 32]))
                .collect(),
            key: "/k".parse().unwrap(),
        }
    }

    fn yes(_: &Name) -> MayAnnounce {
        MayAnnounce::Yes
    }

    fn ids(s: &HashSet<[u8; 32]>) -> Vec<u8> {
        let mut v: Vec<u8> = s.iter().map(|d| d[0]).collect();
        v.sort_unstable();
        v
    }

    #[test]
    fn two_at_the_top_are_live_below_where_they_meet() {
        let mut l = Log::default();
        for (s, h) in [
            (1, held(1, None, &[101])),
            (2, held(2, Some(1), &[102])),
            (3, held(3, Some(2), &[103])),
            (3, held(13, Some(2), &[113])),
        ] {
            l.insert(s, h, yes);
        }
        let live = l.live(yes).clone();
        assert_eq!((ids(&live.names), live.whole), (vec![101, 102], true));
        assert_eq!(ids(&live.off), vec![103, 113]);
        // A next notice settles which branch the device went on with.
        l.insert(4, held(4, Some(13), &[104]), yes);
        let live = l.live(yes).clone();
        assert_eq!(ids(&live.names), vec![101, 102, 104, 113]);
        assert_eq!((ids(&live.off), live.whole), (vec![103], true));
    }

    #[test]
    fn a_chain_with_a_hole_is_not_whole() {
        let mut l = Log::default();
        l.insert(1, held(1, None, &[101]), yes);
        l.insert(3, held(3, Some(2), &[103]), yes);
        assert!(!l.live(yes).whole);
        assert_eq!(l.missing(yes), vec![(2, Some([2; 32]))]);
        l.insert(2, held(2, Some(1), &[102]), yes);
        assert!(l.live(yes).whole && l.missing(yes).is_empty());
        // Grown by one: the same as traced anew.
        l.insert(4, held(4, Some(3), &[104]), yes);
        let grown = ids(&l.live(yes).names);
        l.stir();
        assert_eq!(grown, ids(&l.live(yes).names));
    }

    #[test]
    fn a_huge_gap_asks_its_ends() {
        let mut l = Log::default();
        l.insert(5, held(5, Some(4), &[1]), yes);
        l.insert(1 << 63, held(9, Some(8), &[2]), yes);
        let m = l.missing(yes);
        assert_eq!(m.len(), 64 + 1 + 4);
        assert_eq!(m[0], ((1 << 63) - 1, Some([8; 32])));
        assert!(m.contains(&(6, None)) && m.contains(&(1, None)));
    }

    #[test]
    fn a_new_key_counts_on_from_what_has_no_hole() {
        let mut l = Log::default();
        l.insert(1, held(1, None, &[1]), yes);
        l.insert(2, held(2, Some(1), &[2]), yes);
        l.insert(1 << 63, held(9, Some(8), &[3]), yes);
        assert_eq!(l.end(yes).unwrap().0, 1 << 63);
        assert_eq!(l.end(|_| MayAnnounce::No), Some((2, [2; 32])));
        let live = l.live(|_| MayAnnounce::No);
        assert!(live.names.is_empty() && live.off.is_empty() && live.whole);
    }
}

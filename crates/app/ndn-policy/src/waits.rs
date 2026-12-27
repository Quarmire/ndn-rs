//! What versions wait for (`docs/specs/policy.md`, What `refresh` judges): one index in
//! memory from an awaited Name to those that wait, read both ways. An arrival at the Name
//! judges them again; `Policy::wanted` lists the Names to fetch.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use ndn_packet::Name;
use ndn_signer::StreamKey;

use crate::wire::PolicyId;

/// The most Names `wanted` lists for one writer of one policy.
pub(crate) const PER_WRITER: usize = 64;

/// Who waits: one version, or every version of a stream below a point where a cut's walk
/// stopped (one entry however many they are).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Waiter {
    Version(Name),
    Stream(StreamKey),
}

/// Why a Name is awaited; the order `wanted` lists a writer's Names in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Need {
    /// A certificate or a trust context: step 2.
    Signer,
    /// The policy version named, or its own body in pieces.
    Policy,
    /// A link a cut's walk stopped at, or an envelope gone from the store.
    Link,
    /// The `O_WPREV` of a version that counts already.
    Before,
    /// Awaited, never asked for: another copy at a Name held, or a walk's spent budget.
    Quiet,
}

/// Where one waiter is listed: policy, the writer charged, why, the Name.
type Place = (PolicyId, Name, Need, Name);

/// One writer's awaited Names, in `wanted`'s order, with who waits.
type Awaited = BTreeMap<(Need, Name), BTreeSet<Waiter>>;

#[derive(Debug, Default)]
pub(crate) struct Waits {
    by: HashMap<PolicyId, BTreeMap<Name, Awaited>>,
    at: HashMap<Name, BTreeSet<Place>>,
    of: HashMap<Waiter, BTreeSet<Place>>,
}

impl Waits {
    /// `who` waits for `name`, charged to `writer` of `p`.
    pub(crate) fn add(&mut self, who: Waiter, p: &PolicyId, writer: &Name, why: Need, name: Name) {
        let place = (p.clone(), writer.clone(), why, name.clone());
        self.by
            .entry(p.clone())
            .or_default()
            .entry(writer.clone())
            .or_default()
            .entry((why, name.clone()))
            .or_default()
            .insert(who.clone());
        self.at.entry(name).or_default().insert(place.clone());
        self.of.entry(who).or_default().insert(place);
    }

    /// `who` waits for nothing any more.
    pub(crate) fn clear(&mut self, who: &Waiter) {
        for place in self.of.remove(who).into_iter().flatten() {
            self.unlist(who, &place);
        }
    }

    /// The stops of the streams `gone` holds for, under the policy it names, are forgotten:
    /// every version there is judged again and finds them anew.
    pub(crate) fn clear_streams(&mut self, gone: impl Fn(&PolicyId, &StreamKey) -> bool) {
        let listed: Vec<(Waiter, Place)> = self
            .of
            .iter()
            .filter_map(|(w, places)| match w {
                Waiter::Stream(s) => Some((w, s, places)),
                Waiter::Version(_) => None,
            })
            .flat_map(|(w, s, places)| {
                let gone = &gone;
                places
                    .iter()
                    .filter(move |x| gone(&x.0, s))
                    .map(move |x| (w.clone(), x.clone()))
            })
            .collect();
        for (w, place) in &listed {
            self.remove(w, place);
        }
    }

    fn remove(&mut self, who: &Waiter, place: &Place) {
        self.unlist(who, place);
        if let Some(s) = self.of.get_mut(who) {
            s.remove(place);
            if s.is_empty() {
                self.of.remove(who);
            }
        }
    }

    /// Who waits for `name`, which arrived. A stream's stop there is over; a version stays
    /// listed until it is judged.
    pub(crate) fn arrived(&mut self, name: &Name) -> Vec<Waiter> {
        let places: Vec<Place> = self.at.get(name).into_iter().flatten().cloned().collect();
        let mut out = BTreeSet::new();
        for place in &places {
            let (p, w, why, n) = place;
            let waiting: Vec<Waiter> = self
                .by
                .get(p)
                .and_then(|m| m.get(w))
                .and_then(|m| m.get(&(*why, n.clone())))
                .into_iter()
                .flatten()
                .cloned()
                .collect();
            for who in waiting {
                if matches!(who, Waiter::Stream(_)) {
                    self.remove(&who, place);
                }
                out.insert(who);
            }
        }
        out.into_iter().collect()
    }

    fn unlist(&mut self, who: &Waiter, place: &Place) {
        let (p, w, why, n) = place;
        let Some(writers) = self.by.get_mut(p) else {
            return;
        };
        let Some(names) = writers.get_mut(w) else {
            return;
        };
        let key = (*why, n.clone());
        let Some(waiting) = names.get_mut(&key) else {
            return;
        };
        waiting.remove(who);
        if !waiting.is_empty() {
            return;
        }
        names.remove(&key);
        if names.is_empty() {
            writers.remove(w);
            if writers.is_empty() {
                self.by.remove(p);
            }
        }
        if let Some(places) = self.at.get_mut(n) {
            places.remove(place);
            if places.is_empty() {
                self.at.remove(n);
            }
        }
    }

    /// Whether the version `name` waits for a certificate or a trust context.
    pub(crate) fn waits_for_signer(&self, name: &Name) -> bool {
        (self.of.get(&Waiter::Version(name.clone())))
            .is_some_and(|places| places.iter().any(|x| x.2 == Need::Signer))
    }

    /// How many versions of `p` that `of` names wait for something.
    pub(crate) fn waiting(&self, p: &PolicyId, of: impl Fn(&Name) -> bool) -> usize {
        self.of
            .iter()
            .filter(|(w, places)| {
                matches!(w, Waiter::Version(n) if of(n)) && places.iter().any(|x| x.0 == *p)
            })
            .count()
    }

    /// Per writer of `p`, the first [`PER_WRITER`] Names to ask for.
    pub(crate) fn wanted(&self, p: &PolicyId) -> BTreeMap<Name, Vec<Name>> {
        self.by
            .get(p)
            .into_iter()
            .flatten()
            .map(|(w, names)| {
                let asked = names
                    .keys()
                    .filter(|(why, _)| *why != Need::Quiet)
                    .take(PER_WRITER)
                    .map(|(_, n)| n.clone())
                    .collect();
                (w.clone(), asked)
            })
            .collect()
    }
}

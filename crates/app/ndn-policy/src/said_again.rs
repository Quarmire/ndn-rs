//! Somebody's value said again (`docs/specs/policy.md`, §7b): a version of kind
//! [`KIND_SAID_AGAIN`] repeats the version it names first, and is shown as that one's writer's
//! when it could not have been written for any other reason than that a version between was
//! revoked.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use ndn_object::{KIND_DATA_MIN, KIND_SAID_AGAIN, PARENTS_MAX, VersionName, is_value};
use ndn_packet::Name;
use ndn_refusal::Refused;

use crate::changes;
use crate::policy::{Policy, State, Ver};
use crate::trust::Signer;
use crate::wire::PolicyId;

/// How many answers are kept (BY5): a collection with 10,000 values isn't walked at each reading.
const ANSWERS: usize = 1 << 14;

/// The version said again, and who signed it.
type Answer = Option<(VersionName, Signer)>;

/// The answers given, by object, until one of its versions comes, or begins or ceases to count.
#[derive(Debug, Default)]
pub(crate) struct Answers {
    pub of: HashMap<(PolicyId, Name), HashMap<Name, Answer>>,
    count: usize,
    #[cfg(test)]
    pub walks: u64,
}

impl Answers {
    pub fn keep(&mut self, at: (PolicyId, Name), version: Name, answer: Answer) {
        if self.count >= ANSWERS {
            self.of.clear();
            self.count = 0;
        }
        self.of.entry(at).or_default().insert(version, answer);
        self.count += 1;
    }
}

/// Something of the object of `v` moved. If an answer was given about it, the object changed for
/// whoever reads it, though its heads may be the same.
pub(crate) fn moved(st: &mut State, v: &Ver) {
    if v.kind < KIND_DATA_MIN || st.said.of.is_empty() {
        return;
    }
    let Some(p) = v.policy_id() else { return };
    let at = (p, v.v.pid());
    if let Some(answers) = st.said.of.remove(&at) {
        st.said.count -= answers.len();
        changes::changed(st, &at.0, at.1);
    }
}

/// A look at the versions of one object, held ones, whether they count or not.
struct Walk<'a> {
    st: &'a State,
    left: usize,
}

/// More steps than one answer may take.
struct TooFar;

/// Every held version that `from` was built on, whether those between count or not. A version's
/// name has the digest of its content, so what it names needs no signature looked at.
fn beneath<'a>(st: &'a State, from: &'a Name) -> HashSet<&'a Name> {
    let mut found = HashSet::new();
    let mut next = vec![from];
    while let Some(v) = next.pop() {
        for q in st.vers.get(v).into_iter().flat_map(|v| &v.parents) {
            if found.insert(q) {
                next.push(q);
            }
        }
    }
    found
}

/// The held versions that `from` was built on without one that `stays` between, the nearest
/// first, at most `most`.
fn void_beneath(st: &State, from: &Name, stays: impl Fn(&Name) -> bool, most: usize) -> Vec<Name> {
    let (mut found, mut at): (Vec<Name>, usize) = (Vec::new(), 0);
    let mut of = from.clone();
    loop {
        for q in st.vers.get(&of).into_iter().flat_map(|v| &v.parents) {
            let new = !stays(q) && st.vers.contains_key(q) && !found.contains(q);
            if new && found.len() < most {
                found.push(q.clone());
            }
        }
        let Some(next) = found.get(at) else {
            return found;
        };
        of = next.clone();
        at += 1;
    }
}

fn repeats(v: &Ver, h: &Name) -> bool {
    v.kind == KIND_SAID_AGAIN && v.parents.first() == Some(h)
}

impl<'a> Walk<'a> {
    fn step(&mut self) -> Result<(), TooFar> {
        self.left = self.left.checked_sub(1).ok_or(TooFar)?;
        Ok(())
    }

    /// What `x`, which repeats `h`, and the versions it names that repeat `h` too, name besides:
    /// all of it has to lie beneath `h` (BY2).
    fn named(&mut self, x: &'a Ver, h: &Name) -> Result<HashSet<&'a Name>, TooFar> {
        let mut named = HashSet::new();
        let mut seen = HashSet::new();
        let mut next = vec![x];
        while let Some(v) = next.pop() {
            self.step()?;
            for q in &v.parents[1..] {
                match self.st.vers.get(q).filter(|row| repeats(row, h)) {
                    Some(row) if seen.insert(q) => next.push(row),
                    Some(_) => {}
                    None => {
                        named.insert(q);
                    }
                }
            }
        }
        Ok(named)
    }

    /// Go down from `next`, the nearest first, through what `through` lets pass, until all of
    /// `wanted` is found. What was `seen` isn't looked at again. Gives where it didn't pass.
    fn down(
        &mut self,
        next: Vec<&'a Name>,
        through: impl Fn(&Name) -> bool,
        wanted: &mut HashSet<&'a Name>,
        seen: &mut HashSet<&'a Name>,
    ) -> Result<Vec<&'a Name>, TooFar> {
        let mut stopped = Vec::new();
        let mut next = VecDeque::from(next);
        while !wanted.is_empty()
            && let Some(at) = next.pop_front()
        {
            self.step()?;
            if !through(at) {
                stopped.push(at);
                continue;
            }
            for q in self.st.vers.get(at).into_iter().flat_map(|v| &v.parents) {
                if seen.insert(q) {
                    wanted.remove(q);
                    next.push_back(q);
                }
            }
        }
        Ok(stopped)
    }

    /// BY1 to BY3 and BY6 for the held version `x` of `p`.
    fn answer(&mut self, p: &PolicyId, x: &'a Ver) -> Result<Answer, TooFar> {
        let st = self.st;
        let Some(heads) = st.heads.get(&(p.clone(), x.v.pid())) else {
            return Ok(None);
        };
        // BY1. What counts in this set is of this very collection and object.
        let Some(h) = (x.parents.first())
            .and_then(|h| st.vers.get(h))
            .filter(|h| h.kind == KIND_DATA_MIN && heads.counts(h.v.name()))
        else {
            return Ok(None);
        };
        let of = h.v.name();
        let mut wanted = self.named(x, of)?;
        let mut others = Vec::new();
        for other in heads.standing().filter(|v| *v != x.v.name()) {
            match st.vers.get(other) {
                // BY3: it has `h` beneath it, which is well only if it fulfils BY2.
                Some(v) if repeats(v, of) => wanted.extend(self.named(v, of)?),
                Some(_) => others.push(other),
                None => {}
            }
        }
        // What `h` was built on by versions alone that count, then what else.
        let mut seen = HashSet::from([of]);
        let counts = |v: &Name| heads.counts(v);
        let stopped = self.down(vec![of], counts, &mut wanted, &mut seen)?;
        // BY6: something `h` was built on only through a version that doesn't count.
        let torn = |q: &Name| {
            wanted.contains(q) && st.vers.get(q).is_some_and(|q| q.kind != KIND_SAID_AGAIN)
        };
        if !x.parents[1..].iter().any(torn) {
            return Ok(None);
        }
        self.down(stopped, |_| true, &mut wanted, &mut seen)?;
        if !wanted.is_empty() {
            return Ok(None);
        }
        // BY3. What `h` was built on was not built on `h`.
        seen.remove(of);
        let mut h_too = HashSet::from([of]);
        self.down(others, |_| true, &mut h_too, &mut seen)?;
        if h_too.is_empty() {
            return Ok(None);
        }
        Ok(Some((h.v.clone(), h.signer.clone())))
    }
}

/// A head that will stand no more, or beside older values, once what some keys signed counts no
/// more.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Torn {
    pub head: VersionName,
    /// One of the keys signed it.
    pub lost: bool,
    /// The version it says again, if it is shown as that one's writer's and none of the keys
    /// signed that.
    pub again: Option<VersionName>,
    /// What it was built on that would stand again.
    pub beneath: Vec<VersionName>,
    /// What else it was built on that doesn't count, the nearest first. A device that was off may
    /// have one of these and never see the head, and has to see that it was written over.
    pub void: Vec<VersionName>,
}

/// What to sign in place of a [`Torn`] head, so that afterwards the same stands as before.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Anew {
    pub kind: u64,
    /// The version whose value it has.
    pub of: VersionName,
    /// The parents of each version, one after the other; `None` is the one before.
    pub rows: Vec<Vec<Option<VersionName>>>,
}

impl Torn {
    /// `None`: what stood last stands again by itself.
    pub fn anew(&self) -> Option<Anew> {
        let mut rest = self.beneath.clone();
        let (kind, of, lead) = match (&self.again, self.lost) {
            (None, true) => {
                // The head itself comes last: what is before it in a row stands meanwhile.
                rest.push(self.head.clone());
                let room = PARENTS_MAX.saturating_sub(rest.len());
                let void = self.void.iter().take(room).cloned();
                rest.splice(0..0, void);
                (KIND_DATA_MIN, self.head.clone(), None)
            }
            (None, false) => (KIND_SAID_AGAIN, self.head.clone(), Some(self.head.clone())),
            (Some(of), lost) => {
                if lost && rest == [of.clone()] {
                    return None;
                }
                rest.retain(|v| v != of);
                rest.insert(0, self.head.clone());
                (KIND_SAID_AGAIN, of.clone(), Some(of.clone()))
            }
        };
        let mut rows: Vec<Vec<Option<VersionName>>> = Vec::new();
        let mut rest = rest.into_iter().map(Some).peekable();
        while rest.peek().is_some() {
            let mut row: Vec<_> = lead.clone().map(Some).into_iter().collect();
            if !rows.is_empty() {
                row.push(None);
            }
            let left = PARENTS_MAX - row.len();
            row.extend(rest.by_ref().take(left));
            rows.push(row);
        }
        Some(Anew { kind, of, rows })
    }
}

impl Policy {
    /// The version of `p` that `v`, which stands there, says again, and who signed that: whose
    /// value it is to be shown as, if the values are the same, which only who reads them can
    /// tell (BY4). `None`: `v` is its own signer's word.
    pub async fn said_again(&self, p: &PolicyId, v: &VersionName) -> Result<Answer, Refused> {
        let is = |x: &Ver| x.kind == KIND_SAID_AGAIN && x.policy_id().as_ref() == Some(p);
        if !self.st().vers.get(v.name()).is_some_and(is) {
            return Ok(None);
        }
        let at = (p.clone(), v.pid());
        // Every version of the object is judged by it.
        self.heads(p, &at.1).await?;
        let mut st = self.st();
        if let Some(known) = st.said.of.get(&at).and_then(|of| of.get(v.name())) {
            return Ok(known.clone());
        }
        let answer = match st.vers.get(v.name()) {
            Some(x) => {
                let left = st.caps.said_steps;
                Walk { st: &st, left }.answer(p, x).unwrap_or(None)
            }
            None => return Ok(None),
        };
        #[cfg(test)]
        {
            st.said.walks += 1;
        }
        st.said.keep(at, v.name().clone(), answer.clone());
        Ok(answer)
    }

    /// The heads of the objects of `p` that will stand otherwise once nothing the keys `lost`
    /// signed counts, as they stand now.
    pub async fn torn(
        &self,
        p: &PolicyId,
        lost: &BTreeSet<[u8; 32]>,
    ) -> Result<Vec<Torn>, Refused> {
        let theirs: BTreeSet<Name> = {
            let st = self.st();
            let members = st.members.get(p).into_iter().flatten();
            let versions = members.filter_map(|n| st.vers.get(n));
            versions
                // A lost device's address ends with its key.
                .filter(|v| is_value(v.kind) && lost.contains(&v.signer.key_digest))
                .map(|v| v.v.pid())
                .collect()
        };
        let mut out = Vec::new();
        for oid in theirs {
            // Every version of it is judged by this.
            let heads = self.heads(p, &oid).await?;
            let mut again = HashMap::new();
            for head in &heads.all {
                if let Some((of, _)) = self.said_again(p, head).await? {
                    again.insert(head.name().clone(), of);
                }
            }
            let st = self.st();
            let Some(set) = st.heads.get(&(p.clone(), oid)) else {
                continue;
            };
            let by_lost = |n: &Name| {
                let v = st.vers.get(n);
                v.is_some_and(|v| lost.contains(&v.signer.key_digest))
            };
            let stays = || set.counting().filter(|(n, _)| !by_lost(n));
            let named: HashSet<&Name> = stays().flat_map(|(_, parents)| parents).collect();
            // What stands already beside a head stood beside it before, too.
            let now: HashSet<&Name> = set.standing().collect();
            let then: BTreeSet<&Name> = stays()
                .map(|(n, _)| n)
                .filter(|n| !named.contains(n) && !now.contains(n))
                .collect();
            for head in set.standing().filter_map(|n| st.vers.get(n)) {
                let name = head.v.name();
                let below = beneath(&st, name);
                let beneath: Vec<VersionName> = (then.iter())
                    .filter(|n| below.contains(*n))
                    .filter_map(|n| st.vers.get(*n))
                    .map(|v| v.v.clone())
                    .collect();
                let lost = by_lost(name);
                if lost || !beneath.is_empty() {
                    let counts = |n: &Name| set.counts(n) && !by_lost(n);
                    let void = void_beneath(&st, name, counts, PARENTS_MAX);
                    let void = void.iter().filter_map(|n| st.vers.get(n));
                    out.push(Torn {
                        head: head.v.clone(),
                        lost,
                        again: again.remove(name).filter(|of| !by_lost(of.name())),
                        beneath,
                        void: void.map(|v| v.v.clone()).collect(),
                    });
                }
            }
        }
        Ok(out)
    }

    /// The held versions of `p` that lie beneath one of `over` which counts: they stand only
    /// once that one doesn't.
    pub fn replaced(&self, p: &PolicyId, over: &HashSet<Name>) -> HashSet<Name> {
        let tops: Vec<(Name, Name)> = {
            let st = self.st();
            let members = st.members.get(p).into_iter().flatten();
            let versions = members
                .filter(|n| over.contains(*n))
                .filter_map(|n| st.vers.get(n));
            versions.map(|v| (v.v.name().clone(), v.v.pid())).collect()
        };
        let mut found: HashSet<Name> = HashSet::new();
        for (top, oid) in tops {
            // Not one lock for all of them: others judge meanwhile.
            let st = self.st();
            let set = st.heads.get(&(p.clone(), oid));
            if !set.is_some_and(|set| set.counts(&top)) {
                continue;
            }
            let mut next = vec![&top];
            while let Some(v) = next.pop() {
                for q in st.vers.get(v).into_iter().flat_map(|v| &v.parents) {
                    if found.insert(q.clone()) {
                        next.push(q);
                    }
                }
            }
        }
        found
    }

    /// Something other than a version came that an object of `p` may read differently by: whoever
    /// asked is told that it changed.
    pub fn touched(&self, p: &PolicyId, oid: &Name) {
        changes::changed(&mut self.st(), p, oid.clone());
    }
}

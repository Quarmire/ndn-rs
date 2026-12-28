//! Somebody's value said again (`docs/specs/policy.md`, §7b): a version of kind
//! [`KIND_SAID_AGAIN`] repeats the version it names first, and is shown as that one's writer's
//! when it could not have been written for any other reason than that a version between was
//! revoked.

use std::collections::{BTreeSet, HashMap, HashSet};

use ndn_object::{KIND_DATA_MIN, KIND_SAID_AGAIN, VersionName};
use ndn_packet::Name;
use ndn_refusal::Refused;

use crate::changes;
use crate::policy::{Policy, State, Ver};
use crate::trust::Signer;
use crate::wire::PolicyId;

/// How many answers are kept (BY5).
const ANSWERS: usize = 4_096;

/// The version said again, and who signed it.
type Answer = Option<(VersionName, Signer)>;

/// The answers given, by object, until one of its versions comes, or begins or ceases to count.
#[derive(Debug, Default)]
pub(crate) struct Answers {
    of: HashMap<(PolicyId, Name), HashMap<Name, Answer>>,
    count: usize,
    #[cfg(test)]
    pub walks: u64,
}

impl Answers {
    fn keep(&mut self, at: (PolicyId, Name), version: Name, answer: Answer) {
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

impl Walk<'_> {
    /// Every version that `from` was built on, as far as the versions between are held and
    /// `through` lets it pass. A version's name has the digest of its content, so what it names
    /// needs no signature looked at.
    fn beneath(
        &mut self,
        from: &Name,
        through: impl Fn(&Name) -> bool,
    ) -> Result<HashSet<Name>, TooFar> {
        let mut found = HashSet::new();
        let mut next = vec![from];
        while let Some(v) = next.pop() {
            self.left = self.left.checked_sub(1).ok_or(TooFar)?;
            let Some(v) = self.st.vers.get(v).filter(|_| through(v)) else {
                continue;
            };
            for q in &v.parents {
                if found.insert(q.clone()) {
                    next.push(q);
                }
            }
        }
        Ok(found)
    }

    /// BY2: `x` repeats `h`, and whatever else it names lies `beneath` that, or repeats it in the
    /// same way.
    fn repeats(&mut self, x: &Ver, h: &Name, beneath: &HashSet<Name>) -> Result<bool, TooFar> {
        let mut seen = HashSet::new();
        let mut next = vec![x];
        while let Some(v) = next.pop() {
            self.left = self.left.checked_sub(1).ok_or(TooFar)?;
            if v.kind != KIND_SAID_AGAIN || v.parents.first() != Some(h) {
                return Ok(false);
            }
            for q in v.parents[1..].iter().filter(|q| !beneath.contains(*q)) {
                match self.st.vers.get(q) {
                    Some(row) if seen.insert(q) => next.push(row),
                    Some(_) => {}
                    None => return Ok(false),
                }
            }
        }
        Ok(true)
    }

    /// BY1 to BY3 and BY6 for the held version `x` of `p`.
    fn answer(&mut self, p: &PolicyId, x: &Ver) -> Result<Answer, TooFar> {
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
        let beneath = self.beneath(of, |_| true)?;
        if !self.repeats(x, of, &beneath)? {
            return Ok(None);
        }
        // BY6: something `h` was built on only through a version that is here and doesn't count.
        let counted = self.beneath(of, |v| heads.counts(v))?;
        let torn = |q: &&Name| {
            beneath.contains(*q)
                && !counted.contains(*q)
                && st.vers.get(*q).is_some_and(|q| q.kind != KIND_SAID_AGAIN)
        };
        if !x.parents[1..].iter().any(|q| torn(&q)) {
            return Ok(None);
        }
        // BY3.
        for other in heads.standing().filter(|v| *v != x.v.name()) {
            let Some(v) = st.vers.get(other) else {
                continue;
            };
            if !self.repeats(v, of, &beneath)? && self.beneath(other, |_| true)?.contains(of) {
                return Ok(None);
            }
        }
        Ok(Some((h.v.clone(), h.signer.clone())))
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

    /// Which of `these` the version `v` was built on, through whatever is held between them,
    /// counting or not.
    pub fn beneath(&self, v: &VersionName, these: &BTreeSet<Name>) -> BTreeSet<Name> {
        let st = self.st();
        let mut walk = Walk {
            st: &st,
            left: usize::MAX,
        };
        let all = walk.beneath(v.name(), |_| true).unwrap_or_default();
        these.iter().filter(|q| all.contains(*q)).cloned().collect()
    }

    /// Something other than a version came that an object of `p` may read differently by: whoever
    /// asked is told that it changed.
    pub fn touched(&self, p: &PolicyId, oid: &Name) {
        changes::changed(&mut self.st(), p, oid.clone());
    }
}

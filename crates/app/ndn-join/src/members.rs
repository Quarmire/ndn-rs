//! Who is in a collection, as its heads say: the one question codes, joins, links and merges
//! ask.

use std::collections::{BTreeMap, BTreeSet};

use ndn_object::VersionName;
use ndn_packet::Name;
use ndn_policy::{PolicyBody, PolicyId};
use ndn_refusal::Refused;

use crate::{Inner, Role};

pub(crate) struct Now {
    pub(crate) heads: Vec<(VersionName, PolicyBody)>,
    pub(crate) writers: BTreeSet<Name>,
    pub(crate) removed: BTreeSet<Name>,
    /// Whom every list names, or one added; `None` while a list doesn't open here.
    pub(crate) readers: Option<BTreeSet<Name>>,
    /// Whom only one of several lists names, though the others came after it named them: a
    /// device of the owner's may have dropped them.
    pub(crate) doubtful: BTreeSet<Name>,
    /// The removals that codes of this device undid, by person: an older head that still has one
    /// says nothing against them.
    pub(crate) undone: BTreeMap<Name, BTreeSet<[u8; 16]>>,
}

/// The entries for `person` that let them go in `b`, and that `b` itself doesn't undo.
fn standing<'a>(b: &'a PolicyBody, person: &Name) -> impl Iterator<Item = &'a [u8; 16]> {
    let person = person.clone();
    (b.removes.iter())
        .filter(move |e| e.person == person)
        .filter(|e| {
            let lifts = |r: &ndn_policy::Readmit| r.person == e.person && r.rid == e.rid;
            !b.readmits.iter().any(lifts)
        })
        .map(|e| &e.rid)
}

impl Now {
    /// Whether `person` is in; `None` while that can't be told.
    pub(crate) fn is_in(&self, person: &Name) -> Option<bool> {
        if self.removed.contains(person) {
            return Some(false);
        }
        if self.writers.contains(person) {
            return Some(true);
        }
        if self.doubtful.contains(person) {
            return None;
        }
        self.readers.as_ref().map(|r| r.contains(person))
    }

    /// Whether `person` is in as `role` asks.
    pub(crate) fn is_in_as(&self, person: &Name, role: Role) -> Option<bool> {
        match role {
            Role::Read => self.is_in(person),
            Role::Write => Some(self.writers.contains(person) && !self.removed.contains(person)),
        }
    }

    /// A version that lists `person`, who is in.
    pub(crate) fn listing(&self, person: &Name) -> Option<Name> {
        let writes = self.heads.iter().find(|(_, b)| b.writers.contains(person));
        let head = writes.or_else(|| self.heads.iter().find(|(_, b)| b.acl.is_some()));
        head.map(|(v, _)| v.name().clone())
    }

    /// The version that says `person` is out.
    pub(crate) fn without(&self, person: &Name) -> Option<Name> {
        let removes = |b: &PolicyBody| standing(b, person).next().is_some();
        let head = self.heads.iter().find(|(_, b)| removes(b));
        let head = head.or_else(|| self.heads.first());
        head.map(|(v, _)| v.name().clone())
    }

    /// Whether the heads name more than one list.
    pub(crate) fn lists_differ(&self) -> bool {
        let lists: BTreeSet<Option<&Name>> =
            self.heads.iter().map(|(_, b)| b.acl.as_ref()).collect();
        lists.len() > 1
    }

    /// Whether the heads differ in who is in, as far as `persons` go: a writer not all of them
    /// list, or more than one list.
    pub(crate) fn splits(&self, persons: &[Name]) -> bool {
        let unlisted = |x: &Name| {
            self.writers.contains(x) && !self.heads.iter().all(|(_, b)| b.writers.contains(x))
        };
        self.heads.len() > 1 && (self.lists_differ() || persons.iter().any(unlisted))
    }
}

impl Inner {
    /// The entries that let `person` go of `p`, over every head, mergeable or not, also during
    /// a hold.
    pub(crate) async fn removals(
        &self,
        p: &PolicyId,
        person: &Name,
    ) -> Result<BTreeSet<[u8; 16]>, Refused> {
        let policy = &self.parts.policy;
        let mut out = BTreeSet::new();
        for h in policy.policy_heads(p).await? {
            out.extend(standing(&policy.body(&h).await?, person).copied());
        }
        Ok(out)
    }

    /// Who is in `p`; `None` on hold, or with no version of it in force here.
    pub(crate) async fn now_in(&self, p: &PolicyId) -> Result<Option<Now>, Refused> {
        let policy = &self.parts.policy;
        if policy.on_hold(p).await? {
            return Ok(None);
        }
        let mut heads = Vec::new();
        for h in policy.policy_heads(p).await? {
            let b = policy.body(&h).await?;
            heads.push((h, b));
        }
        if heads.is_empty() {
            return Ok(None);
        }
        let mut undone: BTreeMap<Name, BTreeSet<[u8; 16]>> = BTreeMap::new();
        for c in self.codes.lock().values() {
            if let (Some(b), Some(_)) = (&c.rec.readmit, &c.rec.used)
                && c.rec.collection == *p
            {
                undone.entry(b.person.clone()).or_default().extend(&b.rids);
            }
        }
        let mut removed: BTreeSet<Name> = policy.members(p).await?.removed.into_iter().collect();
        // Read of the heads alone while only undone entries stand against them.
        let mut back = BTreeSet::new();
        for (person, rids) in &undone {
            let mut of = heads.iter().flat_map(|(_, b)| standing(b, person));
            if removed.contains(person) && of.all(|rid| rids.contains(rid)) {
                removed.remove(person);
                back.insert(person.clone());
            }
        }
        let mut writers: BTreeSet<Name> = (heads.iter())
            .flat_map(|(_, b)| b.writers.iter())
            .filter(|w| !removed.contains(w))
            .cloned()
            .collect();
        writers.insert(p.owner.clone());
        let mut doubtful = BTreeSet::new();
        let readers = if heads.iter().all(|(_, b)| b.acl.is_none()) {
            Some(BTreeSet::new())
        } else {
            self.parts.access.readers(p).await.ok().map(|r| {
                doubtful = r.elsewhere.into_iter().map(|x| x.person).collect();
                let named = r.agreed.into_iter().chain(r.confirm);
                named.map(|x| x.person).collect()
            })
        };
        // The lists leave out whom any head lets go: whether they read isn't known until the
        // heads are one.
        doubtful.extend(back.into_iter().filter(|x| !writers.contains(x)));
        Ok(Some(Now {
            heads,
            writers,
            removed,
            readers,
            doubtful,
            undone,
        }))
    }
}

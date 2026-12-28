//! Who is in a collection, as its heads say: the one question codes, joins, links and merges
//! ask.

use std::collections::BTreeSet;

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
        let removes = |b: &PolicyBody| {
            (b.removes.iter()).filter(|e| e.person == *person).any(|e| {
                let lifts = |r: &ndn_policy::Readmit| r.person == e.person && r.rid == e.rid;
                !b.readmits.iter().any(lifts)
            })
        };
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
        let m = policy.members(p).await?;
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
        Ok(Some(Now {
            heads,
            writers: m.writers.into_iter().collect(),
            removed: m.removed.into_iter().collect(),
            readers,
            doubtful,
        }))
    }
}

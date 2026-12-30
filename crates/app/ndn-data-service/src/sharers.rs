//! Whom one shares with though another device met them (`docs/specs/data-service.md` §7g): the
//! links look in the agent, so it takes in the owner of a collection that is here by the person's
//! list of collections, and at an owner's device each member another own device let in.

use std::collections::{BTreeMap, BTreeSet};

use bytes::Bytes;
use ndn_channel::Core as _;
use ndn_join::Adoption;
use ndn_packet::{Name, NameComponent};
use ndn_policy::PolicyId;
use ndn_refusal::Refused;
use ndn_security::self_certifying::self_certifying_digest;
use sha2::{Digest, Sha256};

use crate::service::Parts;
use crate::store::record;

/// The most taken in by this: a stolen device can enter any collection in the list.
const MOST: usize = 64;

/// `/localhost/ndn-data/sharer/<collection>/<person>`: the id they were taken in under.
fn at(p: &PolicyId, person: &Name) -> Name {
    let part = |n: &Name| NameComponent::generic(n.encode_to_tlv());
    record("sharer")
        .append_component(part(&p.prefix()))
        .append_component(part(person))
}

/// The same in each run, and nobody else's.
fn id_of(p: &PolicyId, person: &Name) -> [u8; 16] {
    let mut id = Sha256::new();
    id.update(b"ndn-data/sharer/1");
    id.update(p.prefix().encode_to_tlv());
    id.update(person.encode_to_tlv());
    let id: [u8; 32] = id.finalize().into();
    let mut first = [0; 16];
    first.copy_from_slice(&id[..16]);
    first
}

/// What a record's name says.
fn read(at: &Name) -> Option<(PolicyId, Name)> {
    let [.., p, person] = at.components() else {
        return None;
    };
    let name = |c: &NameComponent| Name::decode_from_tlv(c.value.clone()).ok();
    Some((PolicyId::of_prefix(&name(p)?)?, name(person)?))
}

impl Parts {
    /// Tell the joins which of `kept` are here by the list alone, and have the agent know those
    /// this person shares with. An error: something is to be tried again.
    pub(crate) async fn see_sharers(&self, kept: &[PolicyId]) -> Result<(), Refused> {
        let joins = self.joins()?;
        let joined = self.joined_here();
        let by_index: BTreeSet<PolicyId> = (kept.iter())
            .filter(|p| p.owner != self.me.person && !joined.contains(p))
            .filter(|p| !self.reasons.is_left(p))
            .cloned()
            .collect();
        joins.index_says(by_index.clone());

        // Of those in doubt nobody is taken in, and nobody goes.
        let (mut with, mut doubt) = (BTreeSet::new(), BTreeSet::new());
        for p in kept {
            let own = p.owner == self.me.person;
            if !own && !by_index.contains(p) {
                continue;
            }
            // Only rules that are here say who is in.
            let Ok((parties, _)) = self.feed.local().parties(p).await else {
                doubt.insert(p.clone());
                continue;
            };
            let mut all: BTreeSet<Name> = parties.writers;
            all.extend(parties.readers);
            if own {
                with.extend(all.into_iter().map(|x| (p.clone(), x)));
            } else if all.contains(&self.me.person) {
                with.insert((p.clone(), p.owner.clone()));
            }
        }
        with.retain(|(_, x)| {
            *x != self.me.person && matches!(self_certifying_digest(x), Ok(Some(_)))
        });

        let records = self.ds.scan_under(&record("sharer"), 0);
        let mut taken: BTreeMap<(PolicyId, Name), Name> = BTreeMap::new();
        for (at, _) in records {
            match read(&at) {
                Some(of) => _ = taken.insert(of, at),
                None => self.ds.remove(&at),
            }
        }
        let mut failed = Ok(());
        let gone: Vec<_> = (taken.iter())
            .filter(|(of, _)| !with.contains(of) && !doubt.contains(&of.0))
            .map(|(of, at)| (of.clone(), at.clone()))
            .collect();
        for (of, at) in gone {
            match self.agent.unadopt(id_of(&of.0, &of.1)).await {
                Ok(()) => {
                    self.ds.remove(&at);
                    taken.remove(&of);
                }
                Err(e) => failed = Err(e),
            }
        }
        for (p, person) in with {
            if self.persons.of_agent(&person) {
                continue;
            }
            let known = taken.contains_key(&(p.clone(), person.clone()));
            if !known && taken.len() >= MOST {
                tracing::warn!(%person, "no more people are taken in by the list of collections");
                break;
            }
            // Their context is asked for with the collection.
            let Some(a) = Adoption::of_versions(&self.persons.versions(&person)) else {
                continue;
            };
            let at = at(&p, &person);
            // First: what a crash leaves undone is undone by it.
            self.ds.insert(at.clone(), Bytes::from_static(&[1]));
            taken.insert((p.clone(), person.clone()), at);
            if let Err(e) = self.agent.adopt(id_of(&p, &person), &a).await {
                tracing::debug!(%person, why = %e.why, "the agent doesn't take them in yet");
                failed = Err(e);
            }
        }
        failed
    }
}

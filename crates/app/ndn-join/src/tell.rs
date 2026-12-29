//! What links in another process are told of the codes and joins (`docs/specs/join.md`, Links in
//! another process): everything once, then only what changed.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use ndn_access::lid_of;
use ndn_notice::Changed;
use ndn_object::Oid;
use ndn_packet::Name;
use ndn_policy::PolicyId;
use ndn_surface::{
    Collection, Departure, Entry, Grant, LinkChange, Mark, Routes, Surfaced, mark_of,
};

use crate::{Inner, Surface};

/// What a table of the links has been told, by which the next changes are found.
#[derive(Debug, Default)]
pub struct Telling {
    /// Whether anything was told that still counts.
    begun: bool,
    collections: BTreeMap<Name, Arc<Collection>>,
    /// The marks told of each folder somebody else is in.
    known: BTreeMap<Name, BTreeSet<Mark>>,
    /// Of these, the versions that weren't held then: that of a value they name wasn't told.
    bare: BTreeSet<Mark>,
    routes: Routes,
    open_until: u64,
    /// By key and folder.
    grants: BTreeMap<([u8; 32], Name), Grant>,
    /// Until each ends: the people let go are told of it when their devices link.
    departures: Vec<Departure>,
}

impl Telling {
    /// What a host was told by `Host::grant`, `revoke_grant` or `departure`. Nothing is to be
    /// told of it yet while everything is: then it comes with [`changes`](Self::changes).
    pub fn entry(&mut self, entry: Entry) -> Option<LinkChange> {
        match &entry {
            Entry::Grant(g) => {
                // Let in again.
                self.departures
                    .retain(|x| (x.key, &x.folder) != (g.key, &g.folder));
                self.grants.insert((g.key, g.folder.clone()), g.clone());
            }
            Entry::Revoke { key, folder } => {
                self.grants.remove(&(*key, folder.clone()));
            }
            Entry::Departure(d) => {
                self.departures
                    .retain(|x| (x.key, &x.folder) != (d.key, &d.folder));
                self.departures.push(d.clone());
            }
        }
        self.begun.then_some(LinkChange::Entry(entry))
    }

    /// The last changes did not arrive, or the table lost what it was told: everything is told
    /// again.
    pub fn again(&mut self) {
        *self = Telling {
            grants: std::mem::take(&mut self.grants),
            departures: std::mem::take(&mut self.departures),
            ..Telling::default()
        };
    }

    /// What is to be told now. `changed`: whose versions may have come since the last call; the
    /// first one looks at all of them.
    pub fn changes(&mut self, joins: &Surface, changed: &Changed) -> Vec<LinkChange> {
        let mut out = Vec::new();
        let Some(inner) = joins.inner.upgrade() else {
            return out;
        };
        let first = !std::mem::replace(&mut self.begun, true);
        if first {
            out.push(LinkChange::Reset);
        }
        let now: BTreeMap<Name, (PolicyId, Arc<Collection>)> = (joins.collections().into_iter())
            .map(|(p, c)| (c.folder.clone(), (p, c)))
            .collect();
        for gone in self.collections.keys().filter(|f| !now.contains_key(*f)) {
            out.push(LinkChange::Gone(gone.clone()));
        }
        self.known.retain(|f, _| now.contains_key(f));
        for (folder, (p, c)) in &now {
            if self.collections.get(folder) != Some(c) {
                out.push(LinkChange::Collection((**c).clone()));
            }
            // Nobody can ask before they are let in.
            let shared = c.persons().any(|x| *x != inner.person);
            if shared || self.grants.keys().any(|(_, f)| f == folder) {
                let marks = self.marks(&inner, folder, p, changed);
                if !marks.is_empty() {
                    let folder = folder.clone();
                    out.push(LinkChange::Known { folder, marks });
                }
            } else {
                // The table drops them too, and what changes until somebody is let in isn't looked at.
                self.known.remove(folder);
            }
        }
        self.collections = now.into_iter().map(|(f, (_, c))| (f, c)).collect();
        let (routes, open_until) = (joins.routes(), inner.open_until());
        if self.routes != routes {
            self.routes = routes.clone();
            out.push(LinkChange::Routes(routes));
        }
        if self.open_until != open_until {
            self.open_until = open_until;
            out.push(LinkChange::OpenUntil(open_until));
        }
        let now_ms = (inner.parts.clock)();
        self.departures.retain(|d| now_ms < d.until_ms);
        if first {
            let grants = self.grants.values().cloned().map(Entry::Grant);
            let gone = self.departures.iter().cloned().map(Entry::Departure);
            out.extend(grants.chain(gone).map(LinkChange::Entry));
        }
        out
    }

    /// The versions of `p` this device has that weren't told of, and their values.
    fn marks(
        &mut self,
        inner: &Inner,
        folder: &Name,
        p: &PolicyId,
        changed: &Changed,
    ) -> Vec<Mark> {
        let policy = &inner.parts.policy;
        let versions = match (changed, self.known.contains_key(folder)) {
            (Changed::These(these), true) => {
                let list = Oid {
                    root: lid_of(p),
                    readable: Vec::new(),
                };
                let list = list.pid();
                let oids: BTreeSet<&Name> = (these.iter())
                    .filter(|(of, _)| of == p)
                    .map(|(_, oid)| oid)
                    .chain([&p.pid, &list])
                    .collect();
                let of = oids.into_iter().map(|oid| policy.versions(p, Some(oid)));
                of.flatten().collect()
            }
            _ => policy.versions(p, None),
        };
        let told = self.known.entry(folder.clone()).or_default();
        let mut marks = Vec::new();
        for (v, _) in versions {
            let Some(mark) = mark_of(v.name()) else {
                continue;
            };
            let new = told.insert(mark);
            if !new && !self.bare.contains(&mark) {
                continue;
            }
            if new {
                marks.push(mark);
            }
            let Some(held) = (inner.parts.objects.store().fetch(v.name())).ok().flatten() else {
                self.bare.insert(mark);
                continue;
            };
            self.bare.remove(&mark);
            let payload = ndn_object::envelope(&held).ok().and_then(|e| e.blob);
            let value = payload.and_then(|(_, digest)| digest.first_chunk().copied());
            marks.extend(value);
        }
        marks
    }
}

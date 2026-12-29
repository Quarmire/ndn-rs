//! What the links of joiners and inviters may carry (`docs/specs/join.md`, What a link carries).
//!
//! A link carries, the policy decides: a name let through is a path and never a right. The rows
//! are `ndn-surface`'s; here is who is in each collection, in a view that is replaced whole at
//! each change, and what of its values this device has.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Weak};

use ndn_access::{key_list_prefix, lid_of, list_prefix};
use ndn_notice::group_of;
use ndn_object::VersionName;
use ndn_packet::Name;
use ndn_policy::PolicyId;
use ndn_refusal::Refused;
use ndn_surface::{
    Collection, InviterRoutes, Routes, Row, Shared, Surfaced, Taking, bare, departure_carries,
    is_ask,
};

use crate::credentials::routable;
use crate::invite::LOOK;
use crate::rt::{self, Instant};
use crate::{Inner, Joins, refusal};

/// Each collection by its folder.
pub(crate) type Views = BTreeMap<Name, (PolicyId, Arc<Collection>)>;

/// The names of `p`'s, and nobody in it.
pub(crate) fn collection_of(p: &PolicyId) -> Collection {
    let lid = lid_of(p);
    Collection {
        folder: p.prefix(),
        owner: p.owner.clone(),
        list: list_prefix(&p.owner, &lid),
        keys: key_list_prefix(&p.owner, &lid),
        group: group_of(p),
        writers: BTreeSet::new(),
        removed: BTreeSet::new(),
        readers: BTreeSet::new(),
        doubted: BTreeSet::new(),
        write: false,
        inviter: None,
    }
}

/// What the links ask of the codes and joins. It holds them weakly: once they are gone it lets
/// nobody in and nothing through.
#[derive(Clone)]
pub struct Surface {
    pub(crate) inner: Weak<Inner>,
}

impl std::fmt::Debug for Surface {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Surface")
            .field("alive", &(self.inner.strong_count() > 0))
            .finish()
    }
}

impl Joins {
    pub fn surface(&self) -> Surface {
        Surface {
            inner: Arc::downgrade(&self.inner),
        }
    }
}

impl Surface {
    /// Every collection here, for links that another process has.
    pub fn collections(&self) -> Vec<(PolicyId, Arc<Collection>)> {
        let i = self.inner.upgrade();
        i.map_or_else(Vec::new, |i| i.views.load().values().cloned().collect())
    }

    /// Until when a stranger's link is worth taking ([`Surfaced::open`]); 0 if none is.
    pub fn open_until(&self) -> u64 {
        self.inner.upgrade().map_or(0, |i| i.open_until())
    }

    fn row(&self, folder: &Name, name: &Name, peer: bool) -> Option<Row> {
        let inner = self.inner.upgrade()?;
        let views = inner.views.load();
        let (p, of) = views.get(folder)?;
        let known = |n: &Name| !peer || inner.parts.policy.is_of(p, n);
        of.row(&inner.parts.device, name, &known)
    }

    async fn take(&self, from: &Name, folder: &Name, version: &Name) -> Result<(), Refused> {
        let i = self.inner.upgrade().ok_or_else(refusal::stopped)?;
        let v = VersionName::parse(bare(version)).ok();
        let p = v
            .as_ref()
            .map(PolicyId::of)
            .filter(|p| p.prefix() == *folder && i.is_in_others(p));
        let (Some(v), Some(p)) = (v.filter(|v| v.keyword() == b"pol"), p) else {
            return Err(refusal::bad_offer(format_args!(
                "{version} is no policy version of a collection joined here; pay it no heed"
            )));
        };
        if !from.has_prefix(&p.owner) || from.len() == p.owner.len() {
            return Err(refusal::bad_offer(format_args!(
                "{from} is no device of {}, who alone lets a person go; pay it no heed",
                p.owner
            )));
        }
        let mut changes = i.parts.notices.changes();
        let until = Instant::now() + i.cfg.ready;
        let want = [v.name().clone()];
        let follow = i.parts.host.follow(&p, &want, from);
        rt::within(rt::ANSWERS_WITHIN, "this device's service", follow).await?;
        while !i.parts.policy.is_of(&p, v.name()) {
            if Instant::now() >= until {
                let why = format_args!("{version} hasn't come yet");
                return Err(refusal::local_wait(why));
            }
            tokio::select! {
                Ok(()) = changes.changed() => {}
                () = rt::sleep(LOOK) => {}
            }
        }
        Ok(())
    }
}

impl Surfaced for Surface {
    fn person(&self) -> Option<Name> {
        self.inner.upgrade().map(|i| i.person.clone())
    }

    fn open(&self) -> bool {
        self.inner
            .upgrade()
            .is_some_and(|i| (i.parts.clock)() < i.open_until())
    }

    fn carries(&self, name: &Name) -> bool {
        let device = self.inner.upgrade().map(|i| i.parts.device.clone());
        device.is_some_and(|d| is_ask(&d, name)) && self.open()
    }

    fn grant_carries(&self, folder: &Name, name: &Name) -> bool {
        self.row(folder, name, false).is_some()
    }

    fn peer_may_ask(&self, folder: &Name, name: &Name) -> bool {
        self.row(folder, name, true).is_some()
    }

    fn peer_may_answer(&self, folder: &Name, person: &Name, name: &Name) -> bool {
        self.inner.upgrade().is_some_and(|i| {
            let views = i.views.load();
            let of = views.get(folder).map(|(_, c)| c);
            of.is_some_and(|c| c.may_answer(&i.parts.device, &i.person, person, name))
        })
    }

    fn departure_carries(&self, version: &Name, name: &Name) -> bool {
        self.inner
            .upgrade()
            .is_some_and(|i| departure_carries(version, name, |v| i.payload_of(v)))
    }

    fn collection(&self, folder: &Name) -> Option<Collection> {
        let i = self.inner.upgrade()?;
        let views = i.views.load();
        views.get(folder).map(|(_, c)| (**c).clone())
    }

    fn shared_with(&self, person: &Name) -> Arc<[Shared]> {
        let i = self.inner.upgrade();
        let of = i.and_then(|i| i.shares.load().get(person).cloned());
        of.unwrap_or_default()
    }

    fn routes(&self) -> Routes {
        let i = self.inner.upgrade();
        i.map(|i| Routes::clone(&i.routes.load()))
            .unwrap_or_default()
    }

    fn changes(&self) -> tokio::sync::watch::Receiver<u64> {
        match self.inner.upgrade() {
            Some(i) => i.view_changes.subscribe(),
            None => tokio::sync::watch::channel(0).1,
        }
    }

    /// Refused (`FixRequest` 162) unless `from`, as the link proved it, is a device of the
    /// collection's owner, and `version` is a policy version of a collection joined here.
    fn take_departure<'a>(
        &'a self,
        from: &'a Name,
        folder: &'a Name,
        version: &'a Name,
    ) -> Taking<'a> {
        Box::pin(self.take(from, folder, version))
    }
}

impl Inner {
    /// Whether `p` is somebody else's that this person is in, by a join here or on another
    /// device.
    fn is_in_others(&self, p: &PolicyId) -> bool {
        self.joined.lock().contains_key(p) || self.elsewhere.lock().contains(p)
    }

    /// The SHA-256 of the payload of `version`, if it is held and in pieces.
    pub(crate) fn payload_of(&self, version: &Name) -> Option<[u8; 32]> {
        let held = self.parts.objects.store().fetch(version).ok().flatten()?;
        let (_, payload) = ndn_object::envelope(&held).ok()?.blob?;
        Some(payload)
    }

    pub(crate) fn routes_of(&self, views: &Views) -> Routes {
        let others = |of: &BTreeSet<Name>, owner: &Name| -> BTreeSet<Name> {
            (of.iter())
                .filter(|x| **x != self.person && *x != owner && routable(&self.parts, x))
                .cloned()
                .collect()
        };
        let mut out = Routes::default();
        let mut own = BTreeSet::new();
        for (_, c) in views.values() {
            let mut persons = others(&c.writers, &c.owner);
            if c.owner == self.person {
                own.append(&mut persons);
            } else {
                if c.removed.contains(&self.person) {
                    // Whoever let this person go learns nothing of what they ask others for.
                    persons.clear();
                } else if c.write {
                    persons.append(&mut others(&c.readers, &c.owner));
                }
                out.joined.push(InviterRoutes {
                    inviter: c.inviter.as_ref().map_or([0; 32], |(_, key)| *key),
                    owner: c.owner.clone(),
                    owned: c.owned(),
                    persons: persons.into_iter().collect(),
                });
            }
        }
        out.own = own.into_iter().collect();
        out
    }

    /// Until when some code's holder is told how it stands: open ones, and those that ended
    /// less than 24 h ago; a used one ends with its time.
    pub(crate) fn open_until(&self) -> u64 {
        let codes = self.codes.lock();
        let until = codes.values().map(|c| c.rec.told_until());
        until.max().unwrap_or(0)
    }
}

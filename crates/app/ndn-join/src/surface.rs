//! What the links of joiners and inviters may carry (`docs/specs/join.md`, What a link carries).
//!
//! A link carries, the policy decides: a name let through is a path and never a right. A
//! collection's folder is its policy's prefix `/<O>/32=pol/<pid>`; the filter of a link for it
//! reads a view that is replaced whole at each change.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Weak};

use bytes::Bytes;
use ndn_access::{AskName, key_list_prefix, lid_of, list_prefix};
use ndn_notice::group_of;
use ndn_object::{VERSION_DIGEST, VersionName, pieces_base};
use ndn_packet::{Name, NameComponent, tlv_type};
use ndn_pair_code::intro_prefix;
use ndn_policy::PolicyId;
use ndn_refusal::Refused;
use ndn_security::sync_group;
use ndn_security::trust_context::TRUST_CONTEXT_KEYWORD;

use crate::credentials::routable;
use crate::invite::{LOOK, pol_prefix};
use crate::rt::{self, Instant};
use crate::{Inner, Joins, refusal};

/// Who is in a collection, as its links need it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Collection {
    pub id: PolicyId,
    /// The owner among them.
    pub writers: BTreeSet<Name>,
    /// Let go; what they wrote before stays.
    pub removed: BTreeSet<Name>,
    /// Whom the list names, if it opens here.
    pub readers: BTreeSet<Name>,
    /// Whether this device's person writes.
    pub write: bool,
    /// The device that let this one in, and its key's digest.
    pub inviter: Option<(Name, [u8; 32])>,
}

/// What a link's grant and its filter know the collection `p` by.
pub fn folder_of(p: &PolicyId) -> Name {
    pol_prefix(p)
}

/// The paths laid for the collections beside a grant's own. A path and never a right: each
/// link's filter decides what crosses it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Routes {
    /// Over the link to the device that let this one in.
    pub joined: Vec<InviterRoutes>,
    /// Over the link to each other device of this person: the other writers of all their
    /// collections, whichever device let them in, in name order.
    pub own: Vec<Name>,
}

/// The paths of one collection joined.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InviterRoutes {
    /// The digest of the inviting device's key.
    pub inviter: [u8; 32],
    pub owner: Name,
    /// The owner, and what lies under them that this device answers for too: a shorter path is
    /// hidden by its own.
    pub owned: Vec<Name>,
    /// The other writers and, for one who writes, the other readers.
    pub persons: Vec<Name>,
}

/// A collection and the names made from it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct View {
    pub(crate) of: Collection,
    pol: Name,
    acl: Name,
    key: Name,
    group: Name,
}

pub(crate) type Views = BTreeMap<Name, Arc<View>>;

/// Why a name crosses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Row {
    Policy,
    List,
    KeyPacket,
    Value,
    Notice,
    HeldCopy,
    HoldProof,
    Sync,
    Announce,
    Channel,
    Context,
    Certificate,
    Intro,
}

/// Every row, so that a case can be asked of each.
#[cfg(test)]
pub(crate) const ROWS: [Row; 13] = [
    Row::Policy,
    Row::List,
    Row::KeyPacket,
    Row::Value,
    Row::Notice,
    Row::HeldCopy,
    Row::HoldProof,
    Row::Sync,
    Row::Announce,
    Row::Channel,
    Row::Context,
    Row::Certificate,
    Row::Intro,
];

fn is_kw(c: &NameComponent, word: &[u8]) -> bool {
    c.typ == tlv_type::KEYWORD && c.value.as_ref() == word
}

fn is_digest(c: &NameComponent) -> bool {
    c.typ == tlv_type::PARAMETERS_SHA256 && c.value.len() == 32
}

/// `name` without an implicit digest at its end.
fn bare(name: &Name) -> Name {
    match name.components().split_last() {
        Some((last, rest)) if last.typ == tlv_type::IMPLICIT_SHA256 => {
            Name::from_components(rest.iter().cloned())
        }
        _ => name.clone(),
    }
}

/// What follows `prefix` in `name`, if anything does.
fn after<'a>(prefix: &Name, name: &'a Name) -> Option<&'a [NameComponent]> {
    let rest = name.components().get(prefix.len()..)?;
    (name.has_prefix(prefix) && !rest.is_empty()).then_some(rest)
}

/// Whether `rest`, below an object's prefix, is a version of it or a piece of one.
fn of_object(rest: &[NameComponent]) -> bool {
    (rest.first()).is_some_and(|c| c.typ == VERSION_DIGEST || is_kw(c, b"piece"))
}

/// The key and certificate names of a person, below their name: of the root (`KEY/…`), their
/// CA, a device (`<role>/<device>/KEY/…`) or the encryption key (`32=enc/KEY/…`).
fn is_certificate(rest: &[NameComponent]) -> bool {
    let plain = |c: &NameComponent| c.typ == tlv_type::NAME_COMPONENT;
    let Some(at) = (rest.iter()).position(|c| plain(c) && c.value.as_ref() == b"KEY") else {
        return false;
    };
    let role = |c: &NameComponent| {
        (ndn_cert::Role::ALL.iter()).any(|r| r.as_str().as_bytes() == c.value.as_ref())
    };
    let whose = match &rest[..at] {
        [] => true,
        [c] => is_kw(c, b"enc") || (plain(c) && c.value.as_ref() == b"CA"),
        [r, d] => plain(r) && plain(d) && role(r),
        _ => false,
    };
    whose
        && match &rest[at + 1..] {
            [id] => plain(id),
            [id, issuer] => plain(id) && plain(issuer),
            [id, issuer, v] => plain(id) && plain(issuer) && v.typ == tlv_type::VERSION,
            _ => false,
        }
}

impl View {
    pub(crate) fn new(of: Collection) -> View {
        let (p, lid) = (&of.id, lid_of(&of.id));
        View {
            pol: pol_prefix(p),
            acl: list_prefix(&p.owner, &lid),
            key: key_list_prefix(&p.owner, &lid),
            group: group_of(p),
            of,
        }
    }

    /// Everyone this collection has to do with.
    pub(crate) fn persons(&self) -> impl Iterator<Item = &Name> {
        let c = &self.of;
        c.writers.iter().chain(&c.removed).chain(&c.readers)
    }

    /// Why `name` crosses a link for this collection, if it does. `known` tells whether the
    /// peer may ask for a value by this name.
    pub(crate) fn row(
        &self,
        device: &Name,
        name: &Name,
        known: &dyn Fn(&Name) -> bool,
    ) -> Option<Row> {
        self.row_to(device, name, known, true)
    }

    fn row_to(
        &self,
        device: &Name,
        name: &Name,
        known: &dyn Fn(&Name) -> bool,
        copies: bool,
    ) -> Option<Row> {
        let name = &bare(name);
        if after(&self.pol, name).is_some_and(of_object) {
            return Some(Row::Policy);
        }
        if after(&self.acl, name).is_some() {
            return Some(Row::List);
        }
        if after(&self.key, name).is_some() {
            return Some(Row::KeyPacket);
        }
        if let Some(rest) = after(&self.group, name) {
            return match rest {
                [c, d] if is_kw(c, b"chan") && is_digest(d) => Some(Row::Announce),
                [v, ..] if v.as_version() == Some(2) => Some(Row::Sync),
                _ => None,
            };
        }
        // The first keyword says what lies under a device or a person, whose own name may hold
        // the proof of their key.
        let c = name.components();
        let Some(at) = c.iter().position(|x| x.typ == tlv_type::KEYWORD) else {
            return self.proves(name);
        };
        let (whose, rest) = (Name::from_components(c[..at].iter().cloned()), &c[at..]);
        if at > 0 && is_kw(&rest[0], b"held") {
            return self
                .held(device, name, &rest[1..], known)
                .filter(|_| copies);
        }
        let gid = self.group.components().last();
        if at > 0 && is_kw(&rest[0], b"ntc") && rest.len() > 2 && rest.get(1) == gid {
            return Some(Row::Notice);
        }
        if is_kw(&rest[0], b"intro") {
            let inviter = self.of.inviter.as_ref().is_some_and(|(d, _)| *d == whose);
            let asks = matches!(rest, [_, d] if is_digest(d));
            return (asks && (whose == *device || inviter)).then_some(Row::Intro);
        }
        if is_kw(&rest[0], b"obj") {
            let writes = self.of.writers.contains(&whose) || self.of.removed.contains(&whose);
            return (writes && rest.len() > 1 && known(name)).then_some(Row::Value);
        }
        if is_kw(&rest[0], b"chan") && rest.len() > 1 {
            let writers = &self.of.writers;
            let of = |w: &Name| whose.has_prefix(w) && whose.len() > w.len();
            return writers.iter().any(of).then_some(Row::Channel);
        }
        self.proves(name)
    }

    /// A person's trust context, or a key or certificate name of theirs.
    fn proves(&self, name: &Name) -> Option<Row> {
        self.persons().find_map(|x| {
            let rest = after(x, name)?;
            if is_kw(&rest[0], TRUST_CONTEXT_KEYWORD) {
                return Some(Row::Context);
            }
            is_certificate(rest).then_some(Row::Certificate)
        })
    }

    /// A held copy of what this table carries itself, or a hold proof's ask for such a version.
    fn held(
        &self,
        device: &Name,
        name: &Name,
        rest: &[NameComponent],
        known: &dyn Fn(&Name) -> bool,
    ) -> Option<Row> {
        if let [_, wanted] = rest {
            let wanted = Name::decode_from_tlv(wanted.value.clone()).ok()?;
            let row = self.row_to(device, &wanted, known, false)?;
            return (row != Row::Intro).then_some(Row::HeldCopy);
        }
        let ask = AskName::parse(name).ok()?;
        self.row_to(device, ask.version.name(), known, false)?;
        Some(Row::HoldProof)
    }
}

/// What the links ask of the codes and joins. It holds them weakly: once they are gone it lets
/// nobody in and nothing through.
#[derive(Clone)]
pub struct Surface {
    inner: Weak<Inner>,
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
    /// Whether a stranger's link is worth taking: a code is open, or ended less than 24 hours
    /// ago, so that its holder is told why.
    pub fn open(&self) -> bool {
        self.inner.upgrade().is_some_and(|i| i.tells_strangers())
    }

    /// Whether an Interest for `name` may cross a stranger's link: an ask, while
    /// [`open`](Self::open).
    pub fn carries(&self, name: &Name) -> bool {
        self.inner.upgrade().is_some_and(|i| {
            let ask = after(&intro_prefix(&i.parts.device), name);
            matches!(ask, Some([d]) if is_digest(d)) && i.tells_strangers()
        })
    }

    /// Whether `name` may cross the link of somebody in the collection of `folder`, as far as
    /// what this device asks for goes. The person's own device names are the link layer's to
    /// add.
    pub fn grant_carries(&self, folder: &Name, name: &Name) -> bool {
        self.row(folder, name, false).is_some()
    }

    /// The same for what the peer asks for: a value only by the full name of a version, or of a
    /// piece of one, that this device knows as the collection's. One of another collection and
    /// one never heard of are refused alike.
    pub fn peer_may_ask(&self, folder: &Name, name: &Name) -> bool {
        self.row(folder, name, true).is_some()
    }

    fn row(&self, folder: &Name, name: &Name, peer: bool) -> Option<Row> {
        let inner = self.inner.upgrade()?;
        let views = inner.views.load();
        let view = views.get(folder)?;
        let known = |n: &Name| !peer || inner.parts.policy.is_of(&view.of.id, n);
        view.row(&inner.parts.device, name, &known)
    }

    /// Whether Data named `name` is taken from a device of `person`, over the link of the
    /// collection of `folder`; what lies under that device's own name is the link layer's to
    /// add. Who isn't the owner answers for themselves alone, so that a guest can't answer in
    /// the owner's place; the rest comes as held copies, under their device's name.
    pub fn peer_may_answer(&self, folder: &Name, person: &Name, name: &Name) -> bool {
        let Some(i) = self.inner.upgrade() else {
            return false;
        };
        let views = i.views.load();
        let Some(view) = views.get(folder) else {
            return false;
        };
        let name = bare(name);
        // Signed by nobody: whoever answers first would say which version is the newest.
        let newest = |c: &[NameComponent]| {
            let at = c.iter().position(|x| is_kw(x, TRUST_CONTEXT_KEYWORD));
            at.is_some_and(|at| c.get(at + 1).is_some_and(|x| is_kw(x, b"metadata")))
        };
        if newest(name.components()) && !name.has_prefix(person) {
            return false;
        }
        if *person == view.of.id.owner {
            return !name.has_prefix(&i.person)
                && view.row(&i.parts.device, &name, &|_| true).is_some();
        }
        after(person, &name).is_some_and(|rest| {
            is_kw(&rest[0], TRUST_CONTEXT_KEYWORD)
                || is_certificate(rest)
                || (is_kw(&rest[0], b"obj") && view.of.writers.contains(person))
        })
    }

    /// This device's person.
    pub fn person(&self) -> Option<Name> {
        self.inner.upgrade().map(|i| i.person.clone())
    }

    /// The paths to lay now; [`changes`](Self::changes) ticks when they change.
    pub fn routes(&self) -> Routes {
        let i = self.inner.upgrade();
        i.map(|i| Routes::clone(&i.routes.load()))
            .unwrap_or_default()
    }

    /// Whether `name` may cross the link of a person `version` lets go: that version, its
    /// pieces, and what proves its owner.
    pub fn departure_carries(&self, version: &Name, name: &Name) -> bool {
        let (version, name) = (bare(version), bare(name));
        if name == version {
            return VersionName::parse(version).is_ok_and(|v| v.keyword() == b"pol");
        }
        let (Some(i), Ok(v)) = (self.inner.upgrade(), VersionName::parse(version.clone())) else {
            return false;
        };
        if v.keyword() != b"pol" {
            return false;
        }
        if let Some(rest) = after(&v.writer(), &name)
            && (is_kw(&rest[0], TRUST_CONTEXT_KEYWORD) || is_certificate(rest))
        {
            return true;
        }
        let held: Option<Bytes> = i.parts.objects.store().fetch(&version).ok().flatten();
        let blob = held.and_then(|w| ndn_object::envelope(&w).ok()?.blob);
        blob.is_some_and(|(_, digest)| {
            after(&pieces_base(&v.object_prefix(), &digest), &name).is_some()
        })
    }

    /// The collection of `folder`.
    pub fn collection(&self, folder: &Name) -> Option<Collection> {
        let i = self.inner.upgrade()?;
        let views = i.views.load();
        views.get(folder).map(|v| v.of.clone())
    }

    /// Ticks when a [`collection`](Self::collection) or the [`routes`](Self::routes) changed;
    /// ends once the joins are gone.
    pub fn changes(&self) -> tokio::sync::watch::Receiver<u64> {
        match self.inner.upgrade() {
            Some(i) => i.view_changes.subscribe(),
            None => tokio::sync::watch::channel(0).1,
        }
    }

    /// The device `from` says that `version` lets this person go of the collection of `folder`.
    /// It is fetched like any version, and counts only as such.
    ///
    /// Refused (`FixRequest` 162) unless `from`, as the link proved it, is a device of the
    /// collection's owner, and `version` is a policy version of a collection joined here.
    pub async fn take_departure(
        &self,
        from: &Name,
        folder: &Name,
        version: &Name,
    ) -> Result<(), Refused> {
        let i = self.inner.upgrade().ok_or_else(refusal::stopped)?;
        let v = VersionName::parse(bare(version)).ok();
        let p = v
            .as_ref()
            .map(PolicyId::of)
            .filter(|p| pol_prefix(p) == *folder && i.joined.lock().contains_key(p));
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

impl Inner {
    pub(crate) fn routes_of(&self, views: &Views) -> Routes {
        let others = |of: &BTreeSet<Name>, owner: &Name| -> BTreeSet<Name> {
            (of.iter())
                .filter(|x| **x != self.person && *x != owner && routable(&self.parts, x))
                .cloned()
                .collect()
        };
        let mut out = Routes::default();
        let mut own = BTreeSet::new();
        for v in views.values() {
            let (c, owner) = (&v.of, &v.of.id.owner);
            let mut persons = others(&c.writers, owner);
            if *owner == self.person {
                own.append(&mut persons);
            } else if let Some((_, inviter)) = c.inviter {
                if c.removed.contains(&self.person) {
                    // Whoever let this person go learns nothing of what they ask others for.
                    persons.clear();
                } else if c.write {
                    persons.append(&mut others(&c.readers, owner));
                }
                let of_owner = [owner.clone(), v.acl.clone(), v.key.clone()];
                out.joined.push(InviterRoutes {
                    inviter,
                    owner: owner.clone(),
                    owned: of_owner.into_iter().chain([sync_group(owner)]).collect(),
                    persons: persons.into_iter().collect(),
                });
            }
        }
        out.own = own.into_iter().collect();
        out
    }

    /// Whether some code is open, or ended less than 24 h ago; a used one ends with its time.
    fn tells_strangers(&self) -> bool {
        let now = (self.parts.clock)();
        self.codes.lock().values().any(|c| c.rec.tells(now))
    }
}

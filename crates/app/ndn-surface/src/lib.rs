//! What the links of a device with collections may carry (`docs/specs/join.md`, What a link
//! carries), by names alone: no policy, list or value is known here.
//!
//! The device's codes and joins answer the links themselves where both run in one process. Where
//! the links are another's, that process has a [`Table`], kept by commands ([`encode`]).

mod refusal;
mod rows;
mod table;
mod wire;

use std::collections::{BTreeMap, BTreeSet};
use std::pin::Pin;
use std::sync::Arc;

use ndn_packet::Name;
use ndn_refusal::Refused;
use tokio::sync::watch;

pub use rows::{Mark, Row, bare, departure_carries, is_ask, mark_of, stranger_may_ask};
pub use table::{Sink, Table};
pub use wire::encode;

/// Who is in a collection, and the names made for it, as its links need them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Collection {
    /// `/<O>/32=pol/<pid>`: what a link's grant knows it by.
    pub folder: Name,
    pub owner: Name,
    /// `/<O>/32=acl/<lid>`.
    pub list: Name,
    /// `/<O>/32=key/<lid>`.
    pub keys: Name,
    /// `/<O>/32=sync/<gid>`.
    pub group: Name,
    /// The owner among them.
    pub writers: BTreeSet<Name>,
    /// Let go; what they wrote before stays.
    pub removed: BTreeSet<Name>,
    /// Whom the list names, if it opens here.
    pub readers: BTreeSet<Name>,
    /// Those of them whom only one of two lists names: they share nothing by it until one list
    /// says so ([`Self::is_in`]).
    pub doubted: BTreeSet<Name>,
    /// Whether this device's person writes.
    pub write: bool,
    /// The device that let this one in, and its key's digest.
    pub inviter: Option<(Name, [u8; 32])>,
}

/// A collection a person shares with this device's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shared {
    pub folder: Name,
    /// Whether that person writes in it.
    pub writes: bool,
}

/// By person, what they share with this device's.
pub type Shares = BTreeMap<Name, Arc<[Shared]>>;

/// What others share with `me`, by `of`: every collection both are in, if one of the two owns
/// it. Members of somebody else's share nothing by it. What is as `before` stays the same
/// allocation, by which the links see that nothing changed.
pub fn shares<'a>(
    of: impl IntoIterator<Item = &'a Collection>,
    me: &Name,
    before: &Shares,
) -> Shares {
    let mut out: BTreeMap<Name, Vec<Shared>> = BTreeMap::new();
    for c in of {
        if !c.is_in(me) {
            continue;
        }
        let others: BTreeSet<&Name> = match *me == c.owner {
            true => c.writers.iter().chain(&c.readers).collect(),
            false => [&c.owner].into(),
        };
        for x in others.into_iter().filter(|x| *x != me && c.is_in(x)) {
            out.entry(x.clone()).or_default().push(Shared {
                folder: c.folder.clone(),
                writes: *x == c.owner || c.writers.contains(x),
            });
        }
    }
    out.into_iter()
        .map(|(x, of)| {
            let same = before.get(&x).filter(|b| ***b == *of).cloned();
            (x, same.unwrap_or_else(|| of.into()))
        })
        .collect()
}

/// The paths laid for the collections beside a grant's own. A path and never a right: each
/// link's filter decides what crosses it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Routes {
    /// Over the links to the owner's devices.
    pub joined: Vec<InviterRoutes>,
    /// Over the link to each other device of this person: the other writers of all their
    /// collections, whichever device let them in, in name order.
    pub own: Vec<Name>,
}

/// The paths of one collection joined.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InviterRoutes {
    /// The digest of the inviting device's key; zeros for a collection another device of this
    /// person joined.
    pub inviter: [u8; 32],
    pub owner: Name,
    /// The owner, and what lies under them that this device answers for too: a shorter path is
    /// hidden by its own.
    pub owned: Vec<Name>,
    /// The other writers and, for one who writes, the other readers.
    pub persons: Vec<Name>,
}

/// A person let in, or the inviter of this one: the device that holds the key of digest `key`
/// may link with this one for the collection of `folder`. A path, never a right.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub key: [u8; 32],
    pub person: Name,
    pub folder: Name,
    /// Whether the one let in writes in the collection.
    pub write: bool,
}

/// A person let go: their device may be told of `version`, and of nothing else, until
/// `until_ms`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Departure {
    pub key: [u8; 32],
    pub person: Name,
    pub folder: Name,
    /// The policy version that lets them go.
    pub version: Name,
    /// The SHA-256 of its payload, if that is in pieces.
    pub payload: Option<[u8; 32]>,
    pub until_ms: u64,
}

/// What the links hold for one device's key and one collection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    Grant(Grant),
    /// They may no more.
    Revoke {
        key: [u8; 32],
        folder: Name,
    },
    /// Comes just before the `Revoke` of the same key.
    Departure(Departure),
}

/// One change of a [`Table`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkChange {
    /// Only at the front: everything told before is void, and what comes with this is all there
    /// is.
    Reset,
    /// Told whole; what was told of its folder before is replaced, its marks stay.
    Collection(Collection),
    /// The collection of this folder is no more.
    Gone(Name),
    /// Versions and values the device has of the collection of `folder`, which is told before.
    Known {
        folder: Name,
        marks: Vec<Mark>,
    },
    /// In the place of the last ones.
    Routes(Routes),
    /// Until when strangers' links are taken; 0: not at all.
    OpenUntil(u64),
    Entry(Entry),
}

/// What [`Surfaced::take_departure`] comes to.
#[cfg(not(target_arch = "wasm32"))]
pub type Taking<'a> = Pin<Box<dyn Future<Output = Result<(), Refused>> + Send + 'a>>;
/// What [`Surfaced::take_departure`] comes to; it waits on the browser's timers, which are not
/// `Send`.
#[cfg(target_arch = "wasm32")]
pub type Taking<'a> = Pin<Box<dyn Future<Output = Result<(), Refused>> + 'a>>;

/// What the links ask of a device's codes and joins, at every packet and for what holds then.
pub trait Surfaced: Send + Sync {
    /// This device's person; `None` once whoever knew is gone.
    fn person(&self) -> Option<Name>;

    /// Whether a stranger's link is worth taking: a code is open, or ended less than 24 hours
    /// ago, so that its holder is told why.
    fn open(&self) -> bool;

    /// Whether an Interest for `name` may cross a stranger's link: an ask, while
    /// [`open`](Self::open).
    fn carries(&self, name: &Name) -> bool;

    /// Whether `name` may cross the link of somebody in the collection of `folder`, as far as
    /// what this device asks for goes. The person's own device names are the link layer's to
    /// add.
    fn grant_carries(&self, folder: &Name, name: &Name) -> bool;

    /// The same for what the peer asks for: a value only by the full name of a version, or of a
    /// piece of one, that this device knows as the collection's. One of another collection and
    /// one never heard of are refused alike.
    fn peer_may_ask(&self, folder: &Name, name: &Name) -> bool;

    /// Whether Data named `name` is taken from a device of `person`, over the link of the
    /// collection of `folder`; what lies under that device's own name is the link layer's to
    /// add. Who isn't the owner answers for themselves alone, so that a guest can't answer in
    /// the owner's place; the rest comes as held copies, under their device's name.
    fn peer_may_answer(&self, folder: &Name, person: &Name, name: &Name) -> bool;

    /// Whether `name` may cross the link of a person `version` lets go: that version, its
    /// pieces, and what proves its owner.
    fn departure_carries(&self, version: &Name, name: &Name) -> bool;

    /// The collection of `folder`.
    fn collection(&self, folder: &Name) -> Option<Collection>;

    /// What `person` shares with this device's ([`shares`]): their devices may link for it,
    /// whichever of them was let in by a code. The same allocation until it changes.
    fn shared_with(&self, person: &Name) -> Arc<[Shared]>;

    /// The paths to lay now; [`changes`](Self::changes) ticks when they change.
    fn routes(&self) -> Routes;

    /// Ticks when a [`collection`](Self::collection), the [`routes`](Self::routes) or how long
    /// strangers are told something changed; ends once whoever knew is gone.
    fn changes(&self) -> watch::Receiver<u64>;

    /// The device `from` says that `version` lets this person go of the collection of `folder`.
    /// It is fetched like any version, and counts only as such.
    fn take_departure<'a>(
        &'a self,
        from: &'a Name,
        folder: &'a Name,
        version: &'a Name,
    ) -> Taking<'a>;
}

#[cfg(test)]
mod tests;

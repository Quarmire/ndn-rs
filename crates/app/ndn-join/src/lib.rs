//! Inviting a person into a collection by a short code (`docs/specs/join.md`).
//!
//! The owner's device makes a code; another person types it. One sealed ask and its sealed
//! answer tell each device who the other is, and the owner's device writes the policy version
//! that lets the joiner in. That version alone is the admission: every other record here may be
//! lost at the cost of a new code, never of a wrong member.

mod credentials;
mod keys;
mod records;
mod refusal;
pub mod wire;

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_access::{Access, PersonKeys};
use ndn_notice::Notices;
use ndn_object::Objects;
use ndn_packet::{Data, Name};
use ndn_pair_code::LinkHint;
use ndn_policy::{Policy, PolicyId};
use ndn_refusal::Refused;
use ndn_security::Validator;
use ndn_signer::{BoxFuture, PacketSigner};
use ndn_sync::DataStore;

/// What this crate works on, all of one device.
pub struct Parts {
    pub policy: Arc<Policy>,
    pub access: Arc<Access>,
    pub objects: Arc<Objects>,
    /// Signs with the device's key.
    pub signer: Arc<dyn PacketSigner>,
    /// Only its [`changes`](Notices::changes) are read.
    pub notices: Arc<Notices>,
    pub validator: Arc<Validator>,
    pub keys: Arc<dyn PersonKeys>,
    pub app: ndn_app::Node,
    /// Keeps codes and joins; never served.
    pub records: Arc<dyn DataStore>,
    pub host: Arc<dyn Host>,
    pub device: Name,
    /// Milliseconds since the Unix epoch.
    pub clock: fn() -> u64,
}

/// What a code lets a person do.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// Only a collection with an access list has readers.
    Read = 1,
    Write = 2,
}

/// This device's person as it shows them to others.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Anchor {
    /// The signed trust context, a whole Data.
    pub context: Bytes,
    /// Of a self-certifying person the shortest lineage (`ndn_cert::shortest_lineage`), oldest
    /// first.
    pub lineage: Vec<Bytes>,
}

/// A person the host is asked to take in. Only this crate makes one, from an ask or an answer
/// it verified.
#[derive(Debug)]
pub struct Adoption {
    pub(crate) link: ndn_cert::AnchorLink,
    pub(crate) lineage: Vec<Data>,
}

impl Adoption {
    /// The person, and their signed trust context.
    pub fn link(&self) -> &ndn_cert::AnchorLink {
        &self.link
    }

    /// The versions of the context before it, oldest first; what `ndn_cert::adopt_introduced`
    /// takes.
    pub fn lineage(&self) -> &[Data] {
        &self.lineage
    }
}

/// A person let in, or the inviter of this one: the device that holds the key of digest `key`
/// may link with this one for the collection. A path, never a right.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub key: [u8; 32],
    pub person: Name,
    pub collection: PolicyId,
    /// Whether the one let in writes in the collection.
    pub write: bool,
}

/// A person let go: their device may be told of `version`, and of nothing else, until
/// `until_ms`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Departure {
    pub key: [u8; 32],
    pub person: Name,
    pub collection: PolicyId,
    pub version: Name,
    pub until_ms: u64,
}

/// What the host does for codes and joins.
pub trait Host: Send + Sync {
    /// This device's person, to show; `None` while the device is not enrolled.
    fn anchor(&self) -> Option<Anchor>;
    /// Take in the person, with no network and with the mark of an offline adoption. Given up
    /// on after 5 s. A refusal of `FixRequest` or `AskOwner` is the other side's to mend.
    fn adopt<'a>(&'a self, a: &'a Adoption) -> BoxFuture<'a, Result<(), Refused>>;
    /// Fetch `person`'s trust context fresh, then tell `Policy::refreshed` and
    /// `Access::refreshed`.
    fn refresh<'a>(&'a self, person: &'a Name) -> BoxFuture<'a, Result<(), Refused>>;
    /// Follow `p`: mark its group on the forwarder, `Notices::join`, and `Notices::want` of
    /// `want`. May be called again and again.
    fn follow<'a>(
        &'a self,
        p: &'a PolicyId,
        want: &'a [Name],
    ) -> BoxFuture<'a, Result<(), Refused>>;
    /// Everyone in any collection here, each time the whole set: those the forwarder does not
    /// hold it carries in transit.
    fn carry(&self, persons: &BTreeSet<Name>);
    /// The link key's digest and the addresses to reach this device at, best first; `None`
    /// without a link layer.
    fn addresses(&self) -> Option<LinkHint>;
    /// From now until [`release`](Self::release): the forwarder carries
    /// `introduction_prefixes(inviter)` in transit, and a link to the address `at` is up, with
    /// no key to expect and an empty hello.
    fn reach<'a>(
        &'a self,
        inviter: &'a Name,
        at: Option<SocketAddr>,
        within: Duration,
    ) -> BoxFuture<'a, Result<(), String>>;
    /// End what [`reach`](Self::reach) began; a link that never proved whose it is goes down.
    fn release(&self, inviter: &Name);
    /// In memory only, and never blocks; so are the next two.
    fn grant(&self, g: &Grant);
    fn revoke_grant(&self, key: &[u8; 32], p: &PolicyId);
    /// Comes just before the `revoke_grant` of the same key.
    fn departure(&self, d: &Departure);
}

#[cfg(test)]
mod tests;

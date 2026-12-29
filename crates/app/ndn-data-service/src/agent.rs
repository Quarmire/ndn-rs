//! What the service needs of the person's agent, which holds the keys, the forwarder and the
//! links.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_access::wire::WRAPPED_LEN;
use ndn_app::Connection;
use ndn_join::{Adoption, Anchor};
use ndn_packet::Name;
use ndn_pair_code::LinkHint;
use ndn_refusal::Refused;
use ndn_security::ContentKey;
use ndn_signer::{BoxFuture, PacketSigner};
use tokio::sync::{mpsc, oneshot, watch};

/// Whose device this is, and the key it signs with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Me {
    pub person: Name,
    pub device: Name,
    /// The key's name.
    pub key: Name,
    /// The raw Ed25519 public key.
    pub public: [u8; 32],
}

/// The role of the program that keeps the person's collections, held until it is dropped.
pub struct Serving {
    /// Every key the person marked as suspected, and since when (ms).
    pub marks: Vec<(Name, u64)>,
    /// What each app in a sandbox is allowed, by its id.
    pub allowed: Vec<(String, Allowed)>,
    /// What changes from now on. Its end is the agent's.
    pub events: mpsc::Receiver<Event>,
}

/// What the agent tells the service.
#[derive(Debug)]
pub enum Event {
    /// Every key marked as suspected now, and since when (ms).
    Marks(Vec<(Name, u64)>),
    /// All that the app `app` in a sandbox is allowed now.
    Allowed { app: String, allowed: Allowed },
    /// This device's certificate was renewed: [`Agent::chain`] gives the new one.
    Chain,
    /// Where other devices reach this one now: told first of all, and whenever it changes.
    Address(Option<LinkHint>),
    /// The device `from` says that `version` of the collection of `folder` lets this person go.
    /// Answered with yes once it is in force here.
    Departed {
        from: Name,
        folder: Name,
        version: Name,
        answer: oneshot::Sender<Result<(), Refused>>,
    },
    /// The person is about to revoke `lost`; nothing is signed before the answer, nor after a
    /// refusal. `new_enc`: the certificate of the encryption key that is listed instead then.
    Revoking {
        lost: Vec<LostKey>,
        new_enc: Option<Bytes>,
        answer: oneshot::Sender<Result<Ready, Refused>>,
    },
    /// Whether that was signed: yes also when it isn't known whether it was taken. Told once
    /// after each [`Revoking`](Self::Revoking), answered or not.
    Revoked(bool),
    /// Whether anything kept here was signed with `key`: it isn't to be ended then.
    Wrote {
        key: Name,
        answer: oneshot::Sender<bool>,
    },
    /// Which of the collections kept here `person` owns, may write in or may read, also those
    /// that wait: their prefixes. One of which it can't be told now who is in it is named, too.
    /// Their trust context isn't to be forgotten while there are any.
    Lists {
        person: Name,
        answer: oneshot::Sender<Vec<Name>>,
    },
}

/// A device key of the person's about to be revoked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LostKey {
    pub key: Name,
    /// SHA-256 of the public key, if the agent knows it.
    pub digest: Option<[u8; 32]>,
    /// Since when nothing it signed is trusted (ms), as the revocation will say.
    pub lost_at: u64,
}

/// What of a [`LostKey`]'s the revocation lists by name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeptOfKey {
    pub key: Name,
    /// SHA-256 of the public key that signed it.
    pub digest: [u8; 32],
    /// Full names of versions of the collections' rules and lists.
    pub exact: Vec<Name>,
}

/// The collections are ready for a revocation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ready {
    pub kept: Vec<KeptOfKey>,
    /// What the person should know before they say yes, a line each.
    pub told: Vec<String>,
}

/// What an app in a sandbox may do in a collection; each gives what those before it do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Right {
    /// Read what is kept and hear what is live.
    Read,
    /// Save and send too.
    Write,
    /// Say who is in it too.
    Own,
}

/// What the person allowed an app in a sandbox; the default: nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Allowed {
    /// By name. Here a name counts for the collection of exactly that name.
    pub rights: Vec<(Right, Name)>,
    /// How many octets it may store in all, if the person said so; else 2 GB.
    pub stores: Option<u64>,
}

/// Which app it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppId {
    /// A program that runs with the person's login: it may do everything here.
    Regular,
    /// An app in a sandbox: a Flatpak's id, or `android:<package>`.
    Restricted(String),
}

/// A program of the person on this device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct App {
    /// The process the pass was given to.
    pub pid: u32,
    pub id: AppId,
}

/// The person's agent.
pub trait Agent: Send + Sync {
    fn me(&self) -> Me;

    /// Which program the agent gave `pass`, once. Refused for a pass it didn't give or that was
    /// used.
    fn who<'a>(&'a self, pass: &'a [u8; 16]) -> BoxFuture<'a, Result<App, Refused>>;

    /// `app` owns the collection `name` from now on, and [`Event::Allowed`] says so. Refused when
    /// it owns as many as it may. Yes also when it owns it already.
    fn made<'a>(&'a self, app: &'a str, name: &'a Name) -> BoxFuture<'a, Result<(), Refused>>;

    /// `app` would like `right` in the collection `name`: for the person to decide.
    fn asked(&self, app: &str, name: &Name, right: Right);

    /// Signs as this device.
    fn signer(&self) -> Arc<dyn PacketSigner>;

    /// Take the role. `RetryLater` while another program of this person has it.
    fn serve(&self) -> BoxFuture<'_, Result<Serving, Refused>>;

    /// A connection of its own to the forwarder, a new one each time.
    fn connection(&self) -> BoxFuture<'_, Result<Arc<dyn Connection>, Refused>>;

    /// This device's certificate, then its issuers'.
    fn chain(&self) -> BoxFuture<'_, Result<Vec<Bytes>, Refused>>;

    /// The trust contexts of every person the agent keeps, as they were signed: the newest, and
    /// the first one of a person whose name proves their key.
    fn contexts(&self) -> watch::Receiver<Arc<Vec<Bytes>>>;

    /// This person's reader tags under the list's tag key `t_pub`.
    fn tags<'a>(&'a self, t_pub: &'a [u8; 32]) -> BoxFuture<'a, Result<Vec<[u8; 16]>, Refused>>;

    /// The content key in `wrapped`, the value of the key packet `name`.
    fn unwrap<'a>(
        &'a self,
        t_pub: &'a [u8; 32],
        name: &'a Name,
        wrapped: &'a [u8; WRAPPED_LEN],
    ) -> BoxFuture<'a, Result<ContentKey, Refused>>;

    /// This person as others are shown them.
    fn anchor(&self) -> BoxFuture<'_, Result<Anchor, Refused>>;

    /// Keep the person of `a`, taken in under `id`, if that wasn't undone; then
    /// [`contexts`](Self::contexts) has them.
    fn adopt<'a>(&'a self, id: [u8; 16], a: &'a Adoption) -> BoxFuture<'a, Result<(), Refused>>;

    /// Let go whom `id` took in, if nothing else brought them since, and take in nobody under it
    /// from now on. Yes also for an id never heard of.
    fn unadopt(&self, id: [u8; 16]) -> BoxFuture<'_, Result<(), Refused>>;

    /// One command to the table that answers for the links (`ndn_surface::Table::apply`).
    fn links<'a>(&'a self, command: &'a Bytes) -> BoxFuture<'a, Result<(), Refused>>;

    /// Until [`release`](Self::release): the names an invitation of `inviter`'s device needs are
    /// carried, and a link to `at` is up, within `within`.
    fn reach<'a>(
        &'a self,
        inviter: &'a Name,
        at: Option<SocketAddr>,
        within: Duration,
    ) -> BoxFuture<'a, Result<(), Refused>>;

    /// End what [`reach`](Self::reach) began.
    fn release<'a>(&'a self, inviter: &'a Name) -> BoxFuture<'a, Result<(), Refused>>;

    /// Fetch `person`'s trust context anew, past the agent's own publisher and every cache, and
    /// keep it. The version the network gave. Only of a person the agent keeps.
    fn refresh<'a>(&'a self, person: &'a Name) -> BoxFuture<'a, Result<u64, Refused>>;

    /// Let the forwarder and the links carry these groups and these persons' names: the whole
    /// set, in place of the last one.
    fn carry<'a>(
        &'a self,
        groups: &'a [Name],
        persons: &'a [Name],
    ) -> BoxFuture<'a, Result<(), Refused>>;
}

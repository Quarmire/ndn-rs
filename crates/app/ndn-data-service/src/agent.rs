//! What the service needs of the person's agent, which holds the keys, the forwarder and the
//! links.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_access::wire::WRAPPED_LEN;
use ndn_app::Connection;
use ndn_join::{Adoption, Anchor, Line, Stranger};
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
    /// Which of the devices [`Agent::known`] named don't answer at any address of theirs, each
    /// tried five times or more: all of them, whenever that changes.
    Unreached(Vec<Name>),
    /// The device `from` says that `version` of the collection of `folder` lets this person go.
    /// Answered with yes once it is in force here.
    Departed {
        from: Name,
        folder: Name,
        version: Name,
        answer: oneshot::Sender<Result<(), Refused>>,
    },
    /// Which other devices of the person's signed anything here: a recovery revokes their keys
    /// too, with the root that was lost at `lost_at` (ms). Asked before [`Revoking`](Self::Revoking).
    OtherDevices {
        lost_at: u64,
        answer: oneshot::Sender<Result<Vec<OtherDevice>, Refused>>,
    },
    /// The person is about to revoke `lost`; nothing is signed before the answer, nor after a
    /// refusal. `new_enc`: the certificate of the encryption key that is listed instead then.
    /// With this device's own key among them it is a recovery: nothing is written here from the
    /// answer on, the agent takes the time of the answer for when that key was lost, and opens
    /// the service anew as the new device once it is signed.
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

/// The key of another device of the person's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtherDevice {
    pub key: Name,
    /// SHA-256 of its public key.
    pub digest: [u8; 32],
    /// Since when nothing it signed is trusted (ms), when that is sooner than the answer to
    /// [`Event::Revoking`]: it was first seen after the root was lost.
    pub lost_at: Option<u64>,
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
    /// What the person should know before they say yes.
    pub told: Vec<Told>,
}

/// One thing the person should know before a revocation is signed: its text by `Display`, and a
/// code with arguments for a program that says it in its own words.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Told {
    /// This person can't read what is new until a current key of theirs is known here.
    ReadsLater(Name),
    /// This person was let in on one device while another changed who is in, and isn't any more.
    LeftOut(Name),
    /// So many things others wrote count no more: the removed device had changed the rules after
    /// it was lost, and they went by those.
    OthersLost(usize),
    /// So many things the removed device wrote aren't here, or can't be written anew.
    ThingsLost(usize),
    /// So many collections of others are left: only the removed device named them, and this one
    /// had not seen that before it was lost.
    CollectionsLeft(usize),
    /// This device of the person's is to be paired again; what only it has comes then.
    WaitsForDevice(Name),
}

impl Told {
    /// Never changed, nor used again for another thing.
    pub fn code(&self) -> &'static str {
        match self {
            Told::ReadsLater(_) => "reads-later",
            Told::LeftOut(_) => "left-out",
            Told::OthersLost(_) => "others-lost",
            Told::ThingsLost(_) => "things-lost",
            Told::CollectionsLeft(_) => "collections-left",
            Told::WaitsForDevice(_) => "waits-for-device",
        }
    }

    pub fn args(&self) -> Vec<String> {
        match self {
            Told::ReadsLater(name) | Told::LeftOut(name) | Told::WaitsForDevice(name) => {
                vec![name.to_string()]
            }
            Told::OthersLost(n) | Told::ThingsLost(n) | Told::CollectionsLeft(n) => {
                vec![n.to_string()]
            }
        }
    }
}

impl std::fmt::Display for Told {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Told::ReadsLater(person) => write!(
                f,
                "{person} reads the collections they are in again once a current key of theirs is \
                 known here"
            ),
            Told::LeftOut(person) => write!(
                f,
                "{person} was let into a collection on one of your devices while another changed \
                 who is in it, and will not be in it; invite them again if they should be"
            ),
            Told::OthersLost(n) => write!(
                f,
                "after it was lost, the removed device changed who may do what; what others wrote \
                 by that will be gone ({n} in all): ask them to save it again"
            ),
            Told::CollectionsLeft(n) => write!(
                f,
                "your devices leave the collections of others that only the removed device had \
                 joined, as far as this one knows after it was lost ({n} in all): if one of them \
                 is yours to keep, ask who shared it for a new invitation"
            ),
            Told::WaitsForDevice(device) => write!(
                f,
                "what your device {device} has and this one doesn't comes once it is paired with \
                 this one"
            ),
            Told::ThingsLost(1) => f.write_str(
                "1 thing the removed device wrote is not on this one, or can't be written anew by \
                 you, and will be gone or show as it was before",
            ),
            Told::ThingsLost(n) => write!(
                f,
                "{n} things the removed device wrote are not on this one, or can't be written \
                 anew by you, and will be gone or show as they were before"
            ),
        }
    }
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

    /// The person's X25519 public encryption key that was listed when they last paired this device
    /// again by a code given here, and the digits agreed: in the trust context the code led to, and
    /// in the one held here at the end. Never one that came by a renewal, a link or a new version
    /// alone. [`Event::Chain`] comes after it changed.
    fn accepted_key(&self) -> BoxFuture<'_, Result<Option<[u8; 32]>, Refused>>;

    /// On the device that pairs the person's others: their earlier encryption keys that are more
    /// than it can give to one paired later (`ndn_namespace::older::left_out`). Elsewhere none.
    fn keys_not_given(&self) -> BoxFuture<'_, Result<Vec<Name>, Refused>> {
        Box::pin(async { Ok(Vec::new()) })
    }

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

    /// Other people's devices this one may dial, each at the addresses it says it has: the whole
    /// set, in place of the last one. A place to try and nothing more: it admits nobody.
    fn known<'a>(&'a self, devices: &'a [(Name, LinkHint)]) -> BoxFuture<'a, Result<(), Refused>>;

    /// End what [`reach`](Self::reach) began.
    fn release<'a>(&'a self, inviter: &'a Name) -> BoxFuture<'a, Result<(), Refused>>;

    /// Fetch `person`'s trust context anew, past the agent's own publisher and every cache, and
    /// keep it. The version the network gave. Only of a person the agent keeps.
    fn refresh<'a>(&'a self, person: &'a Name) -> BoxFuture<'a, Result<u64, Refused>>;

    /// Fetch the trust contexts of `from`'s person over that device's link alone, keep what
    /// follows from the one kept by the rule for roots, and say what the last one is
    /// (`ndn_namespace::another_line::look`); then [`contexts`](Self::contexts) has it.
    fn line_of<'a>(&'a self, from: &'a Stranger) -> BoxFuture<'a, Result<Line, Refused>>;

    /// Ask the person whether `line` of `from`, which wasn't kept, is theirs, showing both
    /// fingerprints and the app that brought the code, if one did; the answer is the agent's to take, and never an app's. After a yes
    /// exactly that line is kept in the place of the old one
    /// (`ndn_namespace::another_line::take`).
    fn ask_about(&self, from: &Stranger, line: &Line);

    /// Let the forwarder and the links carry these groups and these persons' names: the whole
    /// set, in place of the last one.
    fn carry<'a>(
        &'a self,
        groups: &'a [Name],
        persons: &'a [Name],
    ) -> BoxFuture<'a, Result<(), Refused>>;
}

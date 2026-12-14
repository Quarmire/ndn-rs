//! What the holder asks of the program around it (`SHAPES-ATTACH.md` §5): who may do what
//! ([`AttachAuth`]) and how spaces are made, joined and invited to ([`HolderSpaces`]).
//!
//! Both are traits because the policy is the program's, not the library's: ndn-agent keeps the
//! grants file and ndf's naming of spaces. The dispatcher (stage A2) asks
//! [`AttachAuth::grant`] for **every** record, so the lookup must be a lock-free snapshot.
//! Nothing here names a socket or a file.

use std::sync::Arc;

use async_trait::async_trait;
use ndn_foundation_types::Name;
use tokio::sync::watch;

use super::link::Peer;
use crate::error::NextStep;
use crate::host::NodeHandle;
use crate::{HeapError, HeldHeap};

/// What a grant lets an app do in a space, in the order of its power: a write right includes
/// read, own includes both. A right is the whole space: a grant cannot name a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Right {
    /// Read the space: `get`, `kept`, `members`.
    Read = 1,
    /// Write the space: `put`, `emit`, `serve`.
    Write = 2,
    /// Own the space: `change` its members and `invite`. The person grants it by making or
    /// joining the space with the app.
    Own = 3,
}

impl Right {
    /// The number the wire carries.
    pub fn number(self) -> u8 {
        self as u8
    }

    /// The right a wire number names; `None` for any other.
    pub fn from_number(number: u64) -> Option<Right> {
        match number {
            1 => Some(Right::Read),
            2 => Some(Right::Write),
            3 => Some(Right::Own),
            _ => None,
        }
    }

    /// Whether a grant of `self` allows what `needed` asks.
    pub fn allows(self, needed: Right) -> bool {
        self >= needed
    }
}

impl From<Right> for crate::error::Access {
    fn from(right: Right) -> Self {
        match right {
            Right::Read => crate::error::Access::Read,
            Right::Write => crate::error::Access::Write,
            Right::Own => crate::error::Access::Own,
        }
    }
}

/// The words of a refusal for a space the grant gives `has` on (`None`: it does not name it) when
/// `needs` is asked. The holder says them to an app that asks for more than its grant gives, and
/// an attached heap says the same to its caller when its own mirror of the grant already shows
/// the refusal: one text, built from the app's name, the space's name and the two rights, and
/// from nothing the holder knows about the space.
#[cfg(feature = "attach")]
pub(crate) fn refusal_words(app: &str, space: &Name, has: Option<Right>, needs: Right) -> String {
    match (has, needs) {
        (None, _) => format!(
            "the person has not allowed {app} in this space: ask the person to allow this app \
             in the space"
        ),
        (Some(_), Right::Own) => format!(
            "this app does not own {space}: only the app that made or joined it may change its \
             members or invite to it; ask the person to let {app} do so"
        ),
        (Some(_), Right::Write) => format!(
            "this app may only read {space}: ask the person to allow {app} to write in the space"
        ),
        (Some(_), Right::Read) => {
            format!("this app may not read {space}: ask the person to allow this app in the space")
        }
    }
}

/// How the app's name is known: what the grant is keyed by.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum KnownBy {
    /// By the name the app claims: a label on plain Linux, not a proof.
    Claimed = 1,
    /// By its Flatpak id, which comes from the app's sandbox.
    Flatpak = 2,
}

impl KnownBy {
    /// The number the wire carries.
    pub fn number(self) -> u8 {
        self as u8
    }

    /// The method a wire number names; `None` for any other.
    pub fn from_number(number: u64) -> Option<KnownBy> {
        match number {
            1 => Some(KnownBy::Claimed),
            2 => Some(KnownBy::Flatpak),
            _ => None,
        }
    }
}

/// What the person allowed one app: a snapshot, replaced whole when the table changes. It is
/// what `WELCOME` and `GRANT_CHANGED` carry (`A_GRANT`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppGrant {
    /// The app's name, 1 to 64 octets.
    pub app: String,
    /// How the name is known.
    pub known_by: KnownBy,
    /// The spaces the grant names one by one, each with its right. A space neither listed nor
    /// under one of [`prefixes`](Self::prefixes) is answered exactly like one that does not exist.
    pub spaces: Vec<(Name, Right)>,
    /// Rights on name prefixes, judged for every space under the prefix, open here or not (a
    /// space made on another device of the person included). A prefix reaches a space when it
    /// is a whole-component prefix of the space's name **at least as long as the space's owner
    /// namespace** (the components before `32=data`): `/alice` reaches every space
    /// `/alice/32=data/…`, never `/alice/work/32=data/…` (another namespace), `/alicex/…` or
    /// a space of another person the person is a member of. A space's exact entry in
    /// [`spaces`](Self::spaces) is no prefix: `/alice/32=data/a` there does not reach
    /// `/alice/32=data/a/b`.
    pub prefixes: Vec<(Name, Right)>,
    /// Whether the holder witnesses this app's channels (R9's `H_WITNESS`): the holder reads the
    /// app's frames itself before it signs a checkpoint.
    pub witness: bool,
    /// The generation of the whole table this snapshot is from; it moves when any grant does.
    pub generation: u64,
}

impl AppGrant {
    /// The right the grant gives on `space`: the strongest of its exact entry and of every
    /// prefix that reaches it ([`prefixes`](Self::prefixes)); `None` when nothing does.
    pub fn right(&self, space: &Name) -> Option<Right> {
        let exact = self.spaces.iter().filter(|(name, _)| name == space);
        let under = self
            .prefixes
            .iter()
            .filter(|(prefix, _)| prefix_reaches(prefix, space));
        exact.chain(under).map(|(_, right)| *right).max()
    }
}

/// Whether a grant's `prefix` reaches `space`: `space` is a space name, and `prefix` is a
/// whole-component prefix of it no shorter than its owner namespace, so it never reaches a
/// space of another namespace (`/alice` does not reach `/alice/work/32=data/…`).
fn prefix_reaches(prefix: &Name, space: &Name) -> bool {
    let Some(parsed) = crate::wire::parse_space_name(space) else {
        return false;
    };
    let (prefix, space) = (prefix.components(), space.components());
    prefix.len() >= parsed.owner.components().len()
        && prefix.len() <= space.len()
        && space[..prefix.len()] == *prefix
}

/// Why [`AttachAuth::own`] could not record an app's right: the space exists and the person can
/// still allow the app in it.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    /// The person's policy caps the spaces one app may make or join.
    #[error(
        "this app already made or joined {limit} spaces, the most the person allows it; ask the \
         person to raise the cap, or use a space the app already has"
    )]
    TooMany {
        /// The cap.
        limit: usize,
    },
    /// The right could not be written down (the grants file).
    #[error(
        "the app's right on the space could not be recorded: {reason}; fix the agent's grants \
         file (its disk, its permissions), then ask the person to allow this app in the space"
    )]
    Local {
        /// What failed.
        reason: String,
    },
}

impl AuthError {
    /// What to do about it.
    pub fn next(&self) -> NextStep {
        match self {
            AuthError::TooMany { .. } => NextStep::AskOwner,
            AuthError::Local { .. } => NextStep::FixLocal,
        }
    }
}

/// What the holder's dispatcher asks of the program that owns the grants.
pub trait AttachAuth: Send + Sync {
    /// The grant of the app on `peer`'s link: a lock-free snapshot, asked for every record.
    fn grant(&self, peer: &Peer) -> Arc<AppGrant>;

    /// Record that `peer`'s app made or joined `space`: it owns it from now on.
    fn own(&self, peer: &Peer, space: &Name) -> Result<(), AuthError>;

    /// `peer`'s app asked for `right` on `space` and the grant does not give it: the panel lists
    /// the request. **The dispatcher calls it once per (connection, space, right)** (so again
    /// after every reconnect, and at most `DispatcherLimits::asks_per_connection` times a
    /// connection); the implementor dedupes across connections and bounds its list, since a
    /// flood of distinct names must not grow the panel.
    fn asked(&self, peer: &Peer, space: &Name, right: Right);

    /// May `peer`'s app make or join one more space now? Called **before**
    /// [`HolderSpaces::create`] and [`HolderSpaces::join`] do anything, so that a refusal
    /// creates nothing: the panel's cap on the spaces one app made or joined (`AuthError::TooMany`)
    /// or a failure to read it. [`AttachAuth::own`] stays the place that records the right.
    fn may_make(&self, peer: &Peer) -> Result<(), AuthError>;

    /// The generation of the whole table: it moves when any grant does.
    fn changes(&self) -> watch::Receiver<u64>;
}

/// The parameters of an invitation an app asked for (`INVITE`): every field is optional, and the
/// holder defaults and clamps what is absent or out of bounds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OfferRequest {
    /// The role the invitation gives; the holder's default when absent.
    pub role: Option<InviteRole>,
    /// How long the invitation lives, in seconds; the holder's default when absent.
    pub for_s: Option<u32>,
    /// How many tries the code allows; the holder's default when absent.
    pub tries: Option<u32>,
}

/// What an invitation lets the one who uses it be in the space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum InviteRole {
    /// A reader.
    Reader = 0,
    /// A writer.
    Writer = 1,
}

impl InviteRole {
    /// The number the wire carries.
    pub fn number(self) -> u8 {
        self as u8
    }

    /// The role a wire number names; `None` for any other.
    pub fn from_number(number: u64) -> Option<InviteRole> {
        match number {
            0 => Some(InviteRole::Reader),
            1 => Some(InviteRole::Writer),
            _ => None,
        }
    }
}

/// How the holder makes, joins and invites to spaces: the program's, because it owns ndf's
/// naming (`<person>/32=data/<tier>/<random>`) and the invitations (ndn-invite).
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
pub trait HolderSpaces: Send + Sync {
    /// The node the holder runs.
    fn node(&self) -> NodeHandle;

    /// Make a space with `sharing` (1 private, 2 shared, 3 public: ndf's `Sharing`, opaque here)
    /// and return it open. **`create` decides what a sharing value may be** (the dispatcher
    /// invents no extra prompt for a public space): the person's panel is asked through
    /// [`AttachAuth::may_make`], which the dispatcher calls first.
    async fn create(&self, sharing: u8) -> Result<HeldHeap, HeapError>;

    /// An invitation code to `space`, from `offer`: the holder asked `owner_device()` first and
    /// **clamped** the offer before this call: `for_s` is raised to at least
    /// `DispatcherLimits::invite_for_s_min` and cut to `invite_for_s_max`, `tries` is within 1 and
    /// `invite_tries_max` (a field the app left out stays `None`: the implementor's default).
    /// The role is the app's request unchanged; the invitation is a bearer credential, so the
    /// implementor decides what a role may be.
    async fn invite(&self, space: &HeldHeap, offer: OfferRequest) -> Result<String, HeapError>;

    /// Join the space `code` invites to, and return it open.
    async fn join(&self, code: &str) -> Result<HeldHeap, HeapError>;
}

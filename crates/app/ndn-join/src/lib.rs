//! Inviting a person into a collection by a short code (`docs/specs/join.md`).
//!
//! The owner's device makes a code; another person types it. One sealed ask and its sealed
//! answer tell each device who the other is, and the owner's device writes the policy version
//! that lets the joiner in. That version alone is the admission: every other record here may be
//! lost at the cost of a new code, never of a wrong member.

mod credentials;
mod invite;
mod join;
mod keys;
mod members;
mod records;
mod refusal;
mod rt;
mod settle;
mod surface;
mod tell;
pub mod wire;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Weak};
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::Bytes;
use ndn_access::{Access, PersonKeys};
use ndn_notice::Notices;
use ndn_object::Objects;
use ndn_packet::{Data, NackReason, Name};
use ndn_pair_code::{LinkHint, intro_prefix};
use ndn_policy::{Policy, PolicyId};
use ndn_refusal::Refused;
use ndn_security::Validator;
use ndn_signer::{BoxFuture, PacketSigner};
use ndn_surface::{Departure, Grant, Routes};
use ndn_sync::DataStore;
use parking_lot::Mutex;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroize;

use crate::records::{CodeRecord, JoinedRecord, Records};
use crate::settle::Settled;
pub use crate::surface::Surface;
use crate::surface::Views;
pub use crate::tell::Telling;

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
    /// Asks inviters, and is asked by joiners.
    pub app: Arc<ndn_app::Node>,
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
/// it verified, or from versions that a name proves ([`Adoption::of_versions`]).
#[derive(Debug)]
pub struct Adoption {
    pub(crate) link: ndn_cert::AnchorLink,
    pub(crate) lineage: Vec<Data>,
    pub(crate) typed: bool,
}

impl Adoption {
    /// The self-certifying person whose trust context `versions` are, from the first to the
    /// newest held. `None` if their name doesn't prove the first; whoever takes them in looks at
    /// the rest.
    pub fn of_versions(versions: &[Data]) -> Option<Adoption> {
        let copy = |d: &Data| Data::decode(d.raw().clone()).ok();
        let newest = versions.last()?;
        let (ctx, signer) = ndn_cert::open_signed_context(newest).ok()?;
        let person = ctx.namespace().clone();
        let proven = ndn_security::self_certifying::self_certifying_digest(&person);
        matches!(proven, Ok(Some(_))).then_some(())?;
        let (first, _) = ndn_cert::open_signed_context(versions.first()?).ok()?;
        if first.version() != 1 || *first.namespace() != person {
            return None;
        }
        Some(Adoption {
            link: ndn_cert::AnchorLink {
                namespace: person,
                expected_fingerprint: ndn_cert::anchor_fingerprint(&signer),
                min_version: Some(ctx.version()),
                context_data: Some(copy(newest)?),
            },
            lineage: ndn_cert::shortest_lineage(versions),
            typed: false,
        })
    }

    /// Whether this device's person typed the code of a device of theirs, which what is held
    /// here certifies. If it shows exactly that, the host ends the mark that another line of
    /// theirs was found (`ndn_namespace::another_line::settle`).
    pub fn typed(&self) -> bool {
        self.typed
    }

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

/// A device that shows its person by a root key other than those known here for them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stranger {
    pub person: Name,
    pub device: Name,
    /// The digest of the key its link proves: it asks here by a code of this device, and
    /// nobody here is ever asked for it. `None`: its code was typed here, and the link is the
    /// one that [`Host::reach`] made.
    pub key: Option<[u8; 32]>,
    /// The app that brought the code ([`Joins::join_for`]).
    pub app: Option<String>,
}

/// The last trust context of a [`Stranger`]'s person, as that device has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Line {
    pub version: u64,
    /// The fingerprint of the root key that signed it.
    pub anchor: [u8; 32],
    pub stands: Stands,
}

/// How a [`Line`] stands to what is held here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stands {
    /// It is what is held, now if not before: it followed.
    Held,
    /// It is a version held here before a newer one.
    Older,
    /// It doesn't follow, and what is held stands.
    Apart,
}

/// What the host does for codes and joins.
pub trait Host: Send + Sync {
    /// This device's person, to show; `None` while the device is not enrolled.
    fn anchor(&self) -> Option<Anchor>;
    /// Take in the person, with no network and with the mark of an offline adoption. Given up
    /// on after 5 s: a call that is dropped MUST take in nobody, then or later. A refusal of
    /// `FixRequest` or `AskOwner` is the other side's to mend.
    fn adopt<'a>(&'a self, a: &'a Adoption) -> BoxFuture<'a, Result<(), Refused>>;
    /// Fetch `person`'s trust context fresh, and the certificate of the encryption key it lists
    /// if that isn't held; then tell `Policy::refreshed` and `Access::refreshed`.
    fn refresh<'a>(&'a self, person: &'a Name) -> BoxFuture<'a, Result<(), Refused>>;
    /// Fetch the trust contexts of `from`'s person over that device's link alone, and take
    /// what follows from the one held by the rule for roots (`docs/specs/trust-context.md`
    /// §5.2). Given up on when the call is dropped.
    fn line_of<'a>(&'a self, from: &'a Stranger) -> BoxFuture<'a, Result<Line, Refused>>;
    /// Ask this device's person whether `line`, which [`line_of`](Self::line_of) gave for
    /// `from` and didn't take, is to be believed in the place of what is known here; after a
    /// yes the host takes exactly that. Never blocks. Asked again while the question stands it
    /// is one question.
    fn ask_about(&self, from: &Stranger, line: &Line);
    /// Follow `p`: mark its group on the forwarder, `Notices::join`, and `Notices::want_from` of
    /// `want`, which the device `by` told of. May be called again and again.
    fn follow<'a>(
        &'a self,
        p: &'a PolicyId,
        want: &'a [Name],
        by: &'a Name,
    ) -> BoxFuture<'a, Result<(), Refused>>;
    /// Everyone in any collection here, each time the whole set: those the forwarder does not
    /// hold it carries in transit. Each is named by their own key, so that nobody else's names
    /// come with it; empty once the joins are closed.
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
    fn revoke_grant(&self, key: &[u8; 32], folder: &Name);
    /// Comes just before the `revoke_grant` of the same key.
    fn departure(&self, d: &Departure);
    /// Ends once the links go by all that [`Joins::surface`] says and that was granted by the
    /// time of the call. Links that ask the surface itself do at once; a host that tells others
    /// (`ndn_join::Telling`) MUST wait until they took it.
    fn links_told(&self) -> BoxFuture<'_, ()> {
        Box::pin(std::future::ready(()))
    }
}

/// How long the parts of an invitation and a join may take.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// How long [`Joins::invite`] looks for an address when this device has none.
    pub address_within: Duration,
    /// How long a join asks an inviter that doesn't answer.
    pub reach: Duration,
    /// How long a join waits until the collection is usable.
    pub ready: Duration,
    /// Whether a code may name loopback and link-local addresses: for tests, and two devices on
    /// one machine.
    pub local_addresses: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            address_within: Duration::from_secs(5),
            reach: Duration::from_secs(30),
            ready: Duration::from_secs(60),
            local_addresses: false,
        }
    }
}

/// What a code is to offer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    pub role: Role,
    /// From a minute to seven days.
    pub valid_for: Duration,
    /// Let this person back in, who was let go. The code is good for nobody else, and undoes only
    /// the removals known here now: one made later stands. No other code lets them in.
    pub readmit: Option<Name>,
}

/// To write, for a day.
impl Default for Offer {
    fn default() -> Self {
        Offer {
            role: Role::Write,
            valid_for: Duration::from_secs(24 * 3_600),
            readmit: None,
        }
    }
}

/// A code just made. Its text is shown once and kept nowhere.
#[derive(Clone, PartialEq, Eq)]
pub struct Code {
    pub text: String,
    pub id: [u8; 16],
    pub until_ms: u64,
}

impl Drop for Code {
    fn drop(&mut self) {
        self.text.zeroize();
    }
}

/// Never the text, which lets whoever has it in.
impl std::fmt::Debug for Code {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Code")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CodeState {
    Open,
    Used { person: Name },
    Expired,
    Closed,
}

/// A code of this device, as [`Joins::codes`] lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeEntry {
    pub id: [u8; 16],
    pub collection: PolicyId,
    pub role: Role,
    pub until_ms: u64,
    pub state: CodeState,
    /// Why the last ask got no yes: a hold, a split a person must settle, or somebody let go
    /// who tried it.
    pub waiting: Option<Refused>,
}

/// A collection this device was let into.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Joined {
    pub collection: PolicyId,
    pub role: Role,
    /// The person who made the code.
    pub inviter: Name,
}

/// One of them, as [`Joins::joined`] lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinedEntry {
    pub joined: Joined,
    /// What it lacks to be used here (`RetryLater` 163); `None` once nothing.
    pub waiting: Option<Refused>,
}

/// A join and what it waits for.
struct HeldJoin {
    rec: JoinedRecord,
    waiting: Option<Refused>,
}

/// A code and what it waits for.
struct HeldCode {
    rec: CodeRecord,
    waiting: Option<Refused>,
}

/// The codes this device made and the collections it was let into.
pub struct Joins {
    inner: Arc<Inner>,
    /// Ends the answering of asks.
    serving: Mutex<Option<ndn_app::ServeGuard>>,
}

struct Inner {
    parts: Parts,
    cfg: Config,
    /// This device's person.
    person: Name,
    records: Records,
    codes: Mutex<BTreeMap<[u8; 16], HeldCode>>,
    /// The codes whose records are damaged, and what to say of them.
    bad_codes: HashMap<[u8; 16], Refused>,
    joined: Mutex<BTreeMap<PolicyId, HeldJoin>>,
    /// Those of them by which nothing goes ([`Joins::rests`]).
    resting: Mutex<BTreeSet<PolicyId>>,
    /// Collections of others this person is in, as their index says.
    elsewhere: Mutex<BTreeSet<PolicyId>>,
    /// One ask, one closing, one adoption at a time: what one of them read is still so when it
    /// writes, and no two persons are taken in without knowing of each other.
    turn: tokio::sync::Mutex<()>,
    /// Whom the host was asked to take in, and hasn't answered of.
    taking: Mutex<BTreeSet<Name>>,
    /// How many joins under way reach each inviting device.
    reaching: Mutex<BTreeMap<Name, usize>>,
    settled: Mutex<Settled>,
    /// One look at everything at a time.
    settling: tokio::sync::Mutex<()>,
    /// Held to read by a look and by a merge, so that closing waits for them.
    busy: tokio::sync::RwLock<()>,
    /// Asks for a look.
    wake: Arc<tokio::sync::Notify>,
    stop: CancellationToken,
    /// What the filters of the links read, at each packet.
    views: ArcSwap<Views>,
    /// What `views` come to.
    shares: ArcSwap<ndn_surface::Shares>,
    routes: ArcSwap<Routes>,
    /// Ticks when either changed, or a code.
    view_changes: watch::Sender<u64>,
    /// Itself, for what it leaves running.
    me: Weak<Inner>,
}

impl std::fmt::Debug for Joins {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Joins")
            .field("device", &self.inner.parts.device)
            .finish_non_exhaustive()
    }
}

impl Joins {
    /// Take up the codes and joins of `parts.records`, and answer asks under
    /// `/<device>/32=intro`. A damaged record costs its own code or join and no other.
    pub async fn open(parts: Parts, cfg: Config) -> Result<Arc<Self>, Refused> {
        let records = Records(Arc::clone(&parts.records));
        let loaded = records.load();
        for (_, e) in &loaded.bad_codes {
            tracing::warn!(why = %e, "a code answers nobody");
        }
        for e in &loaded.bad {
            tracing::warn!(why = %e, "a record is left out");
        }
        let held = |rec: CodeRecord| (rec.token, HeldCode { rec, waiting: None });
        let recs = loaded.joined.clone();
        let joined = |rec: JoinedRecord| (rec.collection.clone(), HeldJoin { rec, waiting: None });
        // Before the first look, so that no change falls in between.
        let changes = parts.notices.changes();
        let inner = Arc::new_cyclic(|me| Inner {
            person: parts.objects.writer().clone(),
            parts,
            cfg,
            records,
            codes: Mutex::new(loaded.codes.into_iter().map(held).collect()),
            bad_codes: loaded.bad_codes.into_iter().collect(),
            joined: Mutex::new(loaded.joined.into_iter().map(joined).collect()),
            turn: tokio::sync::Mutex::default(),
            taking: Mutex::default(),
            reaching: Mutex::default(),
            resting: Mutex::default(),
            elsewhere: Mutex::default(),
            settled: Mutex::default(),
            settling: tokio::sync::Mutex::default(),
            busy: tokio::sync::RwLock::default(),
            wake: Arc::default(),
            stop: CancellationToken::new(),
            views: ArcSwap::default(),
            shares: ArcSwap::default(),
            routes: ArcSwap::default(),
            view_changes: watch::channel(0).0,
            me: Weak::clone(me),
        });
        // A person newly held may be routed.
        let wake = Arc::clone(&inner.wake);
        let keyring = inner.parts.validator.keyring();
        keyring.on_adoption(move |_| wake.notify_one());
        for rec in &recs {
            inner.look_at(rec).await;
        }
        inner.settle().await;
        let weak = Arc::downgrade(&inner);
        let prefix = intro_prefix(&inner.parts.device);
        let serving = (inner.parts.app)
            .serve(prefix, move |ask, reply| {
                // A task of its own: in a browser the answer isn't `Send`, which the handler
                // must be. The handler waits for it, so that the node counts it as under way.
                let (done, ended) = tokio::sync::oneshot::channel::<()>();
                if let Some(inner) = weak.upgrade() {
                    rt::spawn(async move {
                        let _done = done;
                        let _ = match inner.answer(&ask).await {
                            Some(wire) => reply.respond_bytes(wire).await,
                            None => reply.nack(NackReason::NoRoute).await,
                        };
                    });
                }
                async move {
                    let _ = ended.await;
                }
            })
            .await
            .map_err(refusal::forwarder)?;
        rt::spawn(settle::run(Arc::downgrade(&inner), changes));
        Ok(Arc::new(Joins {
            inner,
            serving: Mutex::new(Some(serving)),
        }))
    }

    /// A code that lets one person into `p`, which is this device's person's own. The code's
    /// record is durable before this returns.
    ///
    /// Refused, with nothing recorded: another person's collection (`AskOwner` 160), a guest or
    /// node device (`UseOtherDevice` 160), what `offer` or the collection can't be
    /// (`FixRequest` 162), a collection nobody can be let into just now (`RetryLater` 162), a
    /// device that can't show who it is (`FixLocal` 161) or has no address (`RetryLater` 160).
    pub async fn invite(&self, p: &PolicyId, offer: Offer) -> Result<Code, Refused> {
        self.inner.invite(p, offer).await
    }

    /// End the code `id`. If somebody is in by it already it counts as used. Closing it again
    /// changes nothing.
    pub async fn close_code(&self, id: &[u8; 16]) -> Result<(), Refused> {
        self.inner.close_code(id).await
    }

    /// The codes of this device whose holders are still told of them.
    pub fn codes(&self) -> Vec<CodeEntry> {
        self.inner.codes()
    }

    /// Join by the code another person gave: ask their device, take in their person, follow the
    /// collection, and return once this person can really read it, or read and write it.
    ///
    /// A join that ended early goes on when the same code is given again; once this device is
    /// let in it asks nobody any more. Refused: a code that doesn't read or is one's own
    /// (`FixRequest` 160, 161), a device that can't join (`FixLocal` 161, `UseOtherDevice`
    /// 160), an inviter who doesn't answer, can't let anyone in now, or let this one in while
    /// something is still missing here (`RetryLater` 161–163), and what only a new code or a
    /// word with the inviter mends (`AskInviter` 160–165).
    pub async fn join(&self, code: &str) -> Result<Joined, Refused> {
        self.inner.join(code, None).await
    }

    /// [`join`](Self::join) by a code that `app` brought: a question to the person names it.
    pub async fn join_for(&self, code: &str, app: Option<&str>) -> Result<Joined, Refused> {
        self.inner.join(code, app).await
    }

    /// The person whose device made `code`: who owns the collection it lets in to. Refused is a
    /// code that doesn't read.
    pub fn inviter_of(&self, code: &str) -> Result<Name, Refused> {
        self.inner.inviter_of(code)
    }

    /// The collection this device was let into by `code`, also when it can't be used yet. Refused
    /// is a code that doesn't read.
    pub fn joined_by(&self, code: &str) -> Result<Option<PolicyId>, Refused> {
        self.inner.joined_by(code)
    }

    /// The collections this device was let into: what to follow again after a restart, and what
    /// each still lacks.
    pub fn joined(&self) -> Vec<JoinedEntry> {
        self.inner.joined()
    }

    /// This device is in `p` no more: its join is forgotten and the inviter's device may no
    /// longer link back for it. Nobody is told, and to join again takes a new code. Nothing, if
    /// it was never joined here.
    pub async fn leave(&self, p: &PolicyId) -> Result<(), Refused> {
        self.inner.leave(p).await
    }

    /// Of the collections joined here `all` were left on another device: their joins are kept,
    /// but until this is said anew without them no link goes by them.
    pub async fn rests(&self, all: BTreeSet<PolicyId>) {
        self.inner.rests(all).await;
    }

    /// `all` are collections of other people that this person is in, whichever device of theirs
    /// joined them, in the place of the last set: the links lay their paths and let the owner's
    /// devices in for them as for one joined here. None the person left belongs in it.
    pub fn index_says(&self, all: BTreeSet<PolicyId>) {
        self.inner.index_says(all);
    }

    /// Stop answering and settling, once what is under way has ended.
    pub async fn close(&self) -> Result<(), Refused> {
        self.serving.lock().take();
        self.inner.stop.cancel();
        let _settled = self.inner.busy.write().await;
        let _turn = self.inner.turn.lock().await;
        self.inner.parts.host.carry(&BTreeSet::new());
        Ok(())
    }
}

impl Drop for Joins {
    fn drop(&mut self) {
        self.inner.stop.cancel();
    }
}

#[cfg(test)]
mod tests;

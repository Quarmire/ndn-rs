//! `AttachedNode`: what an app that does not hold the node uses where a holder uses a `Node`
//! (`SHAPES-ATTACH.md` §4.1, §4.8).
//!
//! ```text
//! AttachedNode ─ Shared ─┬─ reader task ── dispatch ─► request table (by H_REQ) ─► the caller, a feed, a serving
//!                        │                          └─► state mirrors of the open spaces
//!                        ├─ writer task ◄── outbox (urgent, bulk) ◄── calls, drops
//!                        └─ registry of the live space cells (weak)
//! ```
//!
//! **One reader task** demultiplexes the link's records: an answer goes to the call that waits
//! for it, an `ITEM` or `NOTICE` to the feed of its `WATCH`, a `QUESTION` to its serving, a
//! `SPACE_STATE` to the mirror of its space. A record for a request id the table does not hold is
//! dropped and counted. The reader never awaits anything but the link: every hand-over it makes
//! is a push into a queue or a oneshot.
//!
//! **One writer task** sends what calls and drops queued, urgent before bulk; no call awaits
//! `send` (a ring that is full costs the writer a wait and the caller the one-second rule).
//!
//! **A call the holder does not answer in one second** closes the link (`CloseWhy::Silent`) and
//! answers [`HeapError::Local`] (`next()` is `FixLocal`) with the words "the holder (notes, pid
//! 4711) did not answer for 1 s: close it, or restart the agent", the name and pid being the
//! link's `Peer` claims (a hint for the person, not proof: identification is the link's program's;
//! the name is sanitised, see `peer_label`). A call in flight at that moment, and every call made
//! after it until a `rebind`, answers with the same words: the holder keeps the node, so
//! "retry" would be false advice. A `WATCH`, a `SERVE`, a `get` with an `ask` and a durable `put`
//! are exempt from the bound (their answers wait on something that is not the holder's
//! liveness). **When the link is lost for any other reason** every call in flight answers
//! [`HeapError::NotReady`] (`next()` is `RetryLater`): a write, `change`, `create`, `join`,
//! `invite` may or may not have been applied and nothing is sent again (the words say to read
//! with `kept` before writing again); a read (`kept`) in flight says it changed nothing and is
//! not resent either, so that no call waits for a holder with no bound. Every later call answers
//! [`HeapError::NotReady`] with other words ("being reattached") until the holder is reached
//! again.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use crate::error::Access;

use arc_swap::ArcSwap;
use bytes::Bytes;
use futures::FutureExt;
use ndn_foundation_types::Name;
use parking_lot::Mutex;
use tokio::sync::{oneshot, watch};

use super::auth::OfferRequest;
use super::error_map::Failure;
use super::extra::{ExtraBlock, Urgent, connection_over};
use super::feed::{AnswersRoute, KeptRoute};
use super::link::{
    AttachLink, Blob, CloseWhy, ClosedFuture, LinkLost, LostWhy, Peer, RecvFuture, SendFuture,
    TrySend,
};
use super::outbox::{Out, Outbox};
use super::serve::ServeRoute;
use super::space::AttachedSpace;
use super::wire::{self, Done, Open, Record, Refused, SpaceStateBody, Spaces, WireError, WireItem};
use crate::error::HeapError;
use crate::host::NodeHandle;
use crate::node::NodeInner;
use crate::query::{ProofError, ServeError, VerifiedAnswer};
use crate::space::{Heap, SpaceCell};

/// How long an ordinary call waits for the holder before it closes the link.
pub(crate) const CALL_BOUND: Duration = Duration::from_secs(1);

/// The text of a call that was in flight when the link was lost: what is known, and what to do.
pub(crate) const UNKNOWN_OUTCOME: &str = "the holder went away before answering; the write may or \
    may not have been applied: read it with `kept` before writing again";

/// The text of a read that was in flight when the link was lost. A read changed nothing, so it
/// is not resent behind the caller's back (that would be a wait with no bound): ask again.
pub(crate) const LOST_READ: &str = "the holder went away before answering; nothing was changed: \
    read again once the holder is reached (retry)";

/// The text of a call made while the holder is not reached.
pub(crate) const REATTACHING: &str = "the holder is being reattached (retry)";

/// The text of a call made while this process has handed its node over and no holder has taken
/// it yet ([`Node::demote`](crate::Node::demote)).
pub(crate) const HANDOVER: &str = "the holder is being handed over (retry)";

/// The most characters of a peer's claimed name a text shows (the last is an ellipsis when the
/// name is cut).
const LABEL_MAX: usize = 64;

/// The most characters of a claimed name that are looked at: a hostile name costs bounded work.
const LABEL_SCAN: usize = 512;

/// What a name a peer claims for itself becomes before it is put in words for a person: only
/// what a terminal or a panel shows as plain text.
///
/// Removed: every escape sequence (`ESC [` … final byte, `ESC ]` and the other string commands
/// up to `BEL` or `ST`, two-character escapes and their 8-bit forms), the other control
/// characters, and the invisible format characters (bidirectional overrides, zero-width marks,
/// tag characters). Every run of white space (newlines and tabs included) becomes one space.
/// Parentheses and commas, which the sentence uses to set the name and the pid apart, become
/// brackets and semicolons, so a name cannot close the parenthesis and write a pid of its own.
/// Of a claim longer than [`LABEL_SCAN`] characters the rest is ignored; a result longer than
/// [`LABEL_MAX`] is cut with an ellipsis; nothing left is `unnamed`.
pub(crate) fn peer_label(claimed: &str) -> String {
    let words = crate::text::plain(claimed, LABEL_SCAN, LABEL_MAX);
    if words.is_empty() {
        return "unnamed".into();
    }
    words
        .chars()
        .map(|c| match c {
            '(' => '[',
            ')' => ']',
            ',' => ';',
            c => c,
        })
        .collect()
}

/// How many `SPACE_STATE`s of spaces no cell holds yet the node keeps for the answer that names
/// the space (`CREATE`, `JOIN`).
const PENDING_STATES: usize = 8;

/// The most octets a reply may accumulate across records with `A_MORE`, and the most records: a
/// holder that never says "no more" is cut off here (the link is closed as a protocol fault),
/// not when the app's memory ends.
pub(crate) const REPLY_OCTETS_MAX: usize = 8 * 1024 * 1024;
pub(crate) const REPLY_RECORDS_MAX: usize = 256;
/// What an item of a reply is charged besides its value: its names and ids.
const REPLY_ITEM_OVERHEAD: usize = 256;

/// The most `QUESTION`s the handlers of one node answer at once, and of one serving: over it a
/// question is dropped and counted, and the asker counts this server silent.
pub(crate) const QUESTIONS_PER_NODE: usize = 32;
pub(crate) const QUESTIONS_PER_SERVE: usize = 8;

/// A place among the node's `QUESTION`s being answered, given back when it drops.
pub(crate) struct QuestionSlot(Arc<Shared>);

impl Drop for QuestionSlot {
    fn drop(&mut self) {
        self.0.questions.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Shared {
    /// A place for one more question, or `None` at [`QUESTIONS_PER_NODE`] (counted as dropped).
    pub(crate) fn take_question(self: &Arc<Self>) -> Option<QuestionSlot> {
        let taken = self
            .questions
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < QUESTIONS_PER_NODE).then_some(n + 1)
            });
        match taken {
            Ok(_) => Some(QuestionSlot(Arc::clone(self))),
            Err(_) => {
                self.questions_dropped.fetch_add(1, Ordering::AcqRel);
                None
            }
        }
    }

    /// A question was dropped over a bound of its serving.
    pub(crate) fn count_question_dropped(&self) {
        self.questions_dropped.fetch_add(1, Ordering::AcqRel);
    }

    /// How many questions were dropped over the bounds.
    #[cfg(test)]
    pub(crate) fn questions_dropped(&self) -> u64 {
        self.questions_dropped.load(Ordering::Acquire)
    }
}

/// What an `AttachedNode` is made with.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct AttachedConfig {
    /// The name the app claims (what it said in `HELLO`): the words of a refusal made before the
    /// holder is asked name it.
    pub app: String,
    /// The most changes a kept feed of `get` queues before it drops what it cannot hold and reads
    /// the kept values again from the holder (the held `Config::watch_queue`).
    pub watch_queue: usize,
    /// The most octets of values a kept feed queues, beyond the count: a value is in memory here
    /// (the held feed queues references), so the count alone does not bound it.
    pub watch_queue_bytes: usize,
    /// The person whose device the holder is, and the device (what the holder said in
    /// `WELCOME`): an emission of this app names them as its author, and the ring of a channel
    /// the app writes is named under the device. `None` until [`Self::welcomed`]: `emit` then
    /// answers `Local` and says so.
    pub person: Option<Name>,
    /// See [`Self::person`].
    pub device: Option<Name>,
    /// The block of records this node carries besides ndn-heap's (R19, [`super::extra`]): a
    /// record of the holder of a type it claims goes to its handler, never to the node's own
    /// dispatch, and its replies take this link's urgent queue. `None`: such a record is the
    /// holder's fault, as any record the codec refuses.
    pub extra: Option<ExtraBlock>,
}

impl AttachedConfig {
    /// The defaults for the app `app`: a queue of 4,096 changes and 8 MiB.
    pub fn new(app: impl Into<String>) -> AttachedConfig {
        AttachedConfig {
            app: app.into(),
            watch_queue: 4096,
            watch_queue_bytes: 8 * 1024 * 1024,
            person: None,
            device: None,
            extra: None,
        }
    }

    /// This config for the holder that said `person` and `device` in its `WELCOME`.
    #[must_use]
    pub fn welcomed(mut self, person: Name, device: Name) -> AttachedConfig {
        self.person = Some(person);
        self.device = Some(device);
        self
    }
}

/// How long a call waits for the holder.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Bound {
    /// One second: past it the link is closed as silent.
    Ordinary,
    /// As long as the answer takes.
    Unbounded,
}

/// Which queue a request goes into.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lane {
    Urgent,
    Bulk,
}

/// What a call waits for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Expect {
    Done,
    SpaceIs,
    CodeIs,
    Kept,
    Spaces,
    Verified,
    /// A `FORGET`'s `FORGOTTEN`.
    Forgotten,
    /// A `CHAN_OPEN`'s `CHAN_OPENED`.
    Opened,
    /// A `CKPT_SIGN`'s `CKPT_SIGNED` or `CKPT_REFUSED`.
    Signed,
}

/// What answered a call.
pub(crate) enum Answer {
    Done(Done),
    SpaceIs(Name),
    CodeIs(String),
    /// The items of every record of the reply, each with the blob it names.
    Kept(Vec<(WireItem, Option<Blob>)>),
    Spaces(Vec<Name>),
    Verified(Box<VerifiedAnswer>),
    Forgotten(crate::space::Forgotten),
    Opened(Box<wire::ChanOpened>),
    Signed([u8; 64]),
    CkptRefused(wire::CkptRefused),
}

impl Answer {
    fn expected(&self) -> Expect {
        match self {
            Answer::Done(_) => Expect::Done,
            Answer::SpaceIs(_) => Expect::SpaceIs,
            Answer::CodeIs(_) => Expect::CodeIs,
            Answer::Kept(_) => Expect::Kept,
            Answer::Spaces(_) => Expect::Spaces,
            Answer::Verified(_) => Expect::Verified,
            Answer::Forgotten(_) => Expect::Forgotten,
            Answer::Opened(_) => Expect::Opened,
            Answer::Signed(_) | Answer::CkptRefused(_) => Expect::Signed,
        }
    }
}

/// Why a call did not get an answer, or got a refusal.
pub(crate) enum Failed {
    /// The holder refused: what its `REFUSED` says, rebuilt.
    Refused(Failure),
    /// The link was lost with the call in flight.
    Lost,
    /// The holder did not answer in time; the link was closed.
    Hung(String),
    /// The link is down, or the holder is leaving: the call was not sent.
    Down(&'static str),
    /// The request cannot be written: a name or a list over what the codec bounds.
    Encode(WireError),
}

/// A refusal of a kind the call cannot return, by what it says to do; `asked` is the right the
/// call needed, which a refusal that sends the app to the owner names.
fn heap_by_next(
    next: crate::error::NextStep,
    text: String,
    space: &Name,
    asked: Access,
) -> HeapError {
    use crate::error::NextStep;
    match next {
        NextStep::RetryLater => HeapError::NotReady {
            name: space.clone(),
            why: text,
        },
        NextStep::AskOwner => HeapError::NotAllowed {
            space: space.clone(),
            refused: asked,
            why: text,
        },
        NextStep::UseOwnerDevice => HeapError::NotOwner {
            space: space.clone(),
        },
        NextStep::FixName | NextStep::FixRequest => HeapError::BadRequest { why: text },
        NextStep::FixLocal | NextStep::None => HeapError::Local { reason: text },
    }
}

impl Failed {
    /// The call's failure as a [`HeapError`], for a call about `name` that needed `asked`.
    pub(crate) fn heap(self, name: &Name, asked: Access) -> HeapError {
        match self {
            Failed::Refused(failure) => match failure {
                Failure::Heap(e) => e,
                Failure::Attach(a) => heap_by_next(a.next, a.text, name, asked),
                Failure::Unknown(u) => heap_by_next(u.next, u.text, name, asked),
                other @ (Failure::Emit(_)
                | Failure::Serve(_)
                | Failure::Query(_)
                | Failure::Proof(_)) => HeapError::Local {
                    reason: format!(
                        "the holder refused with an error of another kind than this call's \
                         ({}): report it",
                        other.text()
                    ),
                },
            },
            Failed::Lost => HeapError::NotReady {
                name: name.clone(),
                why: UNKNOWN_OUTCOME.into(),
            },
            Failed::Hung(text) => HeapError::Local { reason: text },
            Failed::Down(why) => HeapError::NotReady {
                name: name.clone(),
                why: why.into(),
            },
            Failed::Encode(e) => HeapError::BadRequest { why: e.to_string() },
        }
    }

    /// The failure of a read (`KEPT`): as [`Self::heap`], but a read in flight at the loss changed
    /// nothing, so its words say that and not "the write".
    pub(crate) fn heap_read(self, name: &Name) -> HeapError {
        match self {
            Failed::Lost => HeapError::NotReady {
                name: name.clone(),
                why: LOST_READ.into(),
            },
            other => other.heap(name, Access::Read),
        }
    }

    /// The failure of a `SERVE`, as a [`ServeError`] for `space`.
    pub(crate) fn serve(self, space: &Name) -> ServeError {
        let not_ready = |why: String| ServeError::NotReady {
            space: space.clone(),
            why,
        };
        match self {
            Failed::Refused(failure) => match failure {
                Failure::Serve(e) => e,
                Failure::Heap(HeapError::NotAllowed { why, .. }) => ServeError::NotWriter {
                    space: space.clone(),
                    why,
                },
                Failure::Attach(a) => match a.next {
                    crate::error::NextStep::AskOwner | crate::error::NextStep::UseOwnerDevice => {
                        ServeError::NotWriter {
                            space: space.clone(),
                            why: a.text,
                        }
                    }
                    _ => not_ready(a.text),
                },
                other => not_ready(other.text()),
            },
            Failed::Lost => not_ready(
                "the holder went away before answering the serve: serve again when the holder is \
                 reached (a prefix it registered is free again with the link)"
                    .into(),
            ),
            Failed::Hung(text) => not_ready(text),
            Failed::Down(why) => not_ready(why.into()),
            Failed::Encode(e) => not_ready(e.to_string()),
        }
    }

    /// The failure of a `VERIFY`, as a [`ProofError`].
    pub(crate) fn proof(self) -> ProofError {
        match self {
            Failed::Refused(Failure::Proof(e)) => e,
            Failed::Refused(other) => ProofError::NotJudged { why: other.text() },
            Failed::Lost => ProofError::NotJudged {
                why: "the holder went away before answering".into(),
            },
            Failed::Hung(text) => ProofError::NotJudged { why: text },
            Failed::Down(why) => ProofError::NotJudged { why: why.into() },
            Failed::Encode(e) => ProofError::Malformed { why: e.to_string() },
        }
    }
}

/// What the table delivers to a call.
enum Reply {
    Answer(Answer),
    Refused(Refused),
}

/// A call waiting for its answer.
pub(crate) struct CallEntry {
    tx: oneshot::Sender<Reply>,
    expect: Expect,
    /// The items of the records of a reply with `A_MORE`, until the last.
    kept: Vec<(WireItem, Option<Blob>)>,
    /// The spaces of the records of a `SPACES_ARE` with `A_MORE`.
    spaces: Vec<Name>,
    /// Octets and records the reply has accumulated across `A_MORE`: a holder that never says
    /// "no more" is cut off at a bound, not at the app's memory.
    octets: usize,
    records: usize,
}

/// What the request table holds under an `H_REQ`.
pub(crate) enum Pending {
    Call(CallEntry),
    Kept(KeptRoute),
    Answers(AnswersRoute),
    Serve(ServeRoute),
    /// A listener's `READ_OPEN` (the app's reading half, [`super::reader`]).
    Read(super::reader::ReadRoute),
}

/// Where the node stands with its holder (`SHAPES-ATTACH.md` §6.1).
#[derive(Default)]
pub(crate) enum Phase {
    /// The link is up and the holder has not said it is leaving.
    #[default]
    Live,
    /// The holder said it is leaving: the link is up, no new call starts, and the node waits for
    /// [`AttachedNode::rebind`].
    Leaving,
    /// The link is lost: no new call starts, and the node waits for `rebind` or `promote`.
    Lost,
    /// `rebind` is reaching a new holder: only its own calls are made.
    Staging,
    /// This process became the holder (`promote`): the cells are held, the tasks are over.
    Promoted(Weak<NodeInner>),
}

/// Who makes a call: an app's handle, or the node's own `rebind`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Caller {
    User,
    Rebind,
}

#[derive(Default)]
pub(crate) struct Table {
    pub(crate) map: HashMap<u64, Pending>,
    pub(crate) phase: Phase,
    /// The number of the connection now: what a loss names must be this one.
    pub(crate) epoch: u64,
    /// Set when the one-second rule closed a link: what calls say until the node is rebound.
    pub(crate) hung: Option<Hung>,
    /// This process handed its node over and has had no holder since: calls say the holder is
    /// being handed over, and not reattached.
    pub(crate) handover: bool,
    /// The demotion that made this node failed partway (`Node::demote`): the node will never be
    /// rebound, and every call says [`HeapError::HalfHandedOver`] instead of "retry".
    pub(crate) half_handed: bool,
}

/// A holder that did not answer in time: the connection the rule closed and the words naming the
/// holder (built from the link's peer at that moment).
pub(crate) struct Hung {
    epoch: u64,
    text: String,
}

impl Table {
    /// Whether `access` may register a request now.
    fn admits(&self, access: Caller) -> bool {
        matches!(
            (access, &self.phase),
            (Caller::User, Phase::Live) | (Caller::Rebind, Phase::Staging)
        )
    }
}

/// One link of the node, with its queues: a [`AttachedNode::rebind`] makes a new one.
pub(crate) struct Conn {
    /// Which link of the node's life this is, from 1.
    pub(crate) epoch: u64,
    pub(crate) link: Arc<dyn AttachLink>,
    pub(crate) outbox: Arc<Outbox>,
}

impl Conn {
    /// Start the reader and the writer of this link.
    pub(crate) fn start(self: &Arc<Self>, shared: &Arc<Shared>) {
        tokio::spawn(read_loop(Arc::downgrade(shared), Arc::clone(self)));
        tokio::spawn(write_loop(Arc::downgrade(shared), Arc::clone(self)));
    }
}

/// The link of a node that has none yet: this process handed its node over
/// ([`Node::demote`](crate::Node::demote)) and is between holders, so its attached node is lost
/// from the start. Nothing is sent over it, nothing is read from it, and it is closed already.
struct NoLink {
    peer: Peer,
}

impl NoLink {
    fn new() -> NoLink {
        NoLink {
            peer: Peer {
                uid: 0,
                pid: 0,
                claimed: "no holder yet".into(),
                flatpak: None,
            },
        }
    }

    /// What this link was lost with: this side closed it.
    fn gone() -> LinkLost {
        LinkLost {
            why: LostWhy::Closed,
        }
    }
}

impl AttachLink for NoLink {
    fn peer(&self) -> &Peer {
        &self.peer
    }

    fn send(&self, _record: Bytes) -> SendFuture<'_> {
        futures::future::ready(Err(NoLink::gone())).boxed()
    }

    fn try_send(&self, _record: Bytes) -> Result<(), TrySend> {
        Err(TrySend::Lost(NoLink::gone()))
    }

    fn send_with_blob(&self, _record: Bytes, _blob: Bytes) -> SendFuture<'_> {
        futures::future::ready(Err(NoLink::gone())).boxed()
    }

    fn recv(&self) -> RecvFuture<'_> {
        futures::future::ready(Err(NoLink::gone())).boxed()
    }

    fn close(&self, _why: CloseWhy) {}

    fn closed(&self) -> ClosedFuture<'_> {
        futures::future::ready(NoLink::gone()).boxed()
    }
}

/// What the node and every space of it share: the link, the queues, the table.
pub(crate) struct Shared {
    pub(crate) config: AttachedConfig,
    pub(crate) conn: ArcSwap<Conn>,
    pub(crate) table: Mutex<Table>,
    /// `rebind` and `promote` one at a time: each is all or nothing, and they exclude each other.
    pub(crate) transition: tokio::sync::Mutex<()>,
    next_req: AtomicU64,
    pub(crate) lost: watch::Sender<Option<LinkLost>>,
    /// The live cells of the spaces this node opened, by name (weak: a handle owns its cell).
    pub(crate) registry: Mutex<HashMap<Name, Weak<SpaceCell>>>,
    /// States pushed for a space no cell holds yet.
    pub(crate) pending: Mutex<VecDeque<(Name, SpaceStateBody)>>,
    /// Opens, creates and joins one at a time: a space has one cell.
    gate: tokio::sync::Mutex<()>,
    /// Records for a request id the table does not hold.
    dropped: AtomicU64,
    /// How many times a kept stream was reopened (a slow reader's queue overflowed, or the
    /// holder changed).
    pub(crate) reopened: AtomicU64,
    /// `QUESTION`s being answered by handlers, all servings of the node.
    questions: AtomicUsize,
    /// `QUESTION`s dropped over the bounds: the asker counts this server silent.
    questions_dropped: AtomicU64,
    /// What a demotion left to carry over: the held spaces whose feeds wait for a holder and the
    /// servings to register there. Taken by the rebind that commits, or by a promotion.
    pub(crate) handed: Mutex<Option<super::demote::Handover>>,
    /// The app's channel-only node: its delegated channels and its local feed.
    pub(crate) chan: Arc<super::channel::ChanNode>,
    /// The app's reading half: its listeners, the sessions the holder named and their rings.
    pub(crate) reader: super::reader::Reader,
}

impl Drop for Shared {
    fn drop(&mut self) {
        let conn = self.conn.load();
        conn.outbox.close();
        conn.link.close(CloseWhy::Normal);
    }
}

impl Shared {
    // -- Requests ------------------------------------------------------------------------------

    /// A request id not used before on this link.
    pub(crate) fn alloc_req(&self) -> u64 {
        self.next_req.fetch_add(1, Ordering::AcqRel)
    }

    /// Whether the node is not live: the link is lost or the holder is leaving, a rebind is under
    /// way, or this process holds the node now. No new call starts then.
    pub(crate) fn down(&self) -> bool {
        !matches!(self.table.lock().phase, Phase::Live)
    }

    /// The holder said it is leaving: from now on no call starts (a call in flight goes on), and
    /// the node waits for a rebind. Nothing waits for a grace.
    fn holder_leaving(&self) {
        let mut table = self.table.lock();
        if matches!(table.phase, Phase::Live) {
            table.phase = Phase::Leaving;
        }
    }

    /// Hold `pending` under `req`; `false` when the node is not live.
    pub(crate) fn register(&self, req: u64, pending: Pending) -> bool {
        self.register_as(Caller::User, req, pending)
    }

    /// Hold `pending` under `req` for `access`; `false` when `access` is not allowed now.
    pub(crate) fn register_as(&self, access: Caller, req: u64, pending: Pending) -> bool {
        let mut table = self.table.lock();
        if !table.admits(access) {
            return false;
        }
        table.map.insert(req, pending);
        true
    }

    /// Forget what the table holds under `req`.
    pub(crate) fn unregister(&self, req: u64) -> Option<Pending> {
        self.table.lock().map.remove(&req)
    }

    /// The listener whose `READ_OPEN` is `req`, if the table holds it.
    pub(crate) fn read_listener(&self, req: u64) -> Option<Arc<super::reader::Listener>> {
        match self.table.lock().map.get(&req) {
            Some(Pending::Read(route)) => route.listener(),
            _ => None,
        }
    }

    /// Replace the route of a kept stream by one under a new request id, and send `UNWATCH` for
    /// the old and `WATCH` for the new, in one step under the table's lock so no `ITEM` of the old
    /// stream can find the new route. `false` when the node is not live.
    pub(crate) fn rewatch(
        &self,
        queue: &Arc<super::feed::RemoteQueue>,
        watch: &Arc<super::feed::WatchSpec>,
        holder_changed: bool,
    ) -> bool {
        let mut table = self.table.lock();
        if !matches!(table.phase, Phase::Live) {
            return false;
        }
        self.restart_route(&mut table, queue, watch, holder_changed, true);
        true
    }

    /// The body of [`Self::rewatch`], under the table's lock the caller holds: the stream is
    /// restarted under a new request id and `WATCH` is queued for it, with `UNWATCH` of the old
    /// id when `unwatch_old` (a new link has never heard of the old one).
    pub(crate) fn restart_route(
        &self,
        table: &mut Table,
        queue: &Arc<super::feed::RemoteQueue>,
        watch: &Arc<super::feed::WatchSpec>,
        holder_changed: bool,
        unwatch_old: bool,
    ) {
        let new = self.alloc_req();
        let (generation, old) = queue.restart(holder_changed, new);
        table.map.remove(&old);
        table
            .map
            .insert(new, Pending::Kept(KeptRoute::new(queue, generation, watch)));
        self.reopened.fetch_add(1, Ordering::AcqRel);
        if unwatch_old {
            self.send_control(Record::Unwatch(wire::Unwatch { req: old }));
        }
        self.send_control(watch.request(new));
    }

    /// How many times a kept stream was reopened.
    #[cfg(test)]
    pub(crate) fn rewatches(&self) -> u64 {
        self.reopened.load(Ordering::Acquire)
    }

    /// Reopen every kept stream, as a node that reached a holder again does: with
    /// `holder_changed` each tells [`GetNotice::HolderChanged`] before its first reopened item.
    #[cfg(test)]
    pub(crate) fn reopen_kept_feeds(&self, holder_changed: bool) {
        let feeds: Vec<(Arc<super::feed::RemoteQueue>, Arc<super::feed::WatchSpec>)> = self
            .table
            .lock()
            .map
            .values()
            .filter_map(|p| match p {
                Pending::Kept(route) => Some(route.queue_and_spec()),
                _ => None,
            })
            .collect();
        for (queue, spec) in feeds {
            self.rewatch(&queue, &spec, holder_changed);
        }
    }

    /// Queue a record that needs no answer, urgent. Nothing when the link is over or the record
    /// cannot be written (a drop has no one to tell).
    pub(crate) fn send_control(&self, record: Record) -> bool {
        match record.encode() {
            Ok(record) => self
                .conn
                .load()
                .outbox
                .push_urgent(Out { record, blob: None }),
            Err(e) => {
                tracing::warn!("a record the attached node made could not be written: {e}");
                false
            }
        }
    }

    /// Queue a request, urgent, whose answer is a stream's or a serving's (`WATCH`, `SERVE`).
    pub(crate) fn send_request(&self, record: &Record) -> Result<(), Failed> {
        let octets = record.encode().map_err(Failed::Encode)?;
        if self.conn.load().outbox.push_urgent(Out {
            record: octets,
            blob: None,
        }) {
            Ok(())
        } else {
            Err(self.down_failure())
        }
    }

    /// The words of a holder that did not answer in time, for the person who must close it:
    /// "the holder (notes, pid 4711) did not answer for 1 s: close it, or restart the agent".
    ///
    /// The name and the pid are **the peer's own claims** as the link reports them
    /// ([`Peer::claimed`](super::link::Peer::claimed), [`Peer::pid`](super::link::Peer::pid)):
    /// identification is the program's that made the link (`SO_PEERCRED`), not this library's, so
    /// the text is a hint for the person, never proof of which process hangs (the holder is
    /// "notes, pid 4711" **as it says itself**; the sentence keeps the shape the owner asked
    /// for and the hedge lives here and in `heap.md` §16.8.4). The name is
    /// sanitised ([`peer_label`]) because a hostile holder can claim any name and the words reach
    /// a person's terminal or panel. No secret is in the text: nothing but those two claims and
    /// the bound.
    fn hung_text(conn: &Conn) -> String {
        let peer = conn.link.peer();
        format!(
            "the holder ({}, pid {}) did not answer for {} s: close it, or restart the agent",
            peer_label(&peer.claimed),
            peer.pid,
            CALL_BOUND.as_secs()
        )
    }

    /// How a call that cannot be made answers: [`Failed::Hung`] while the node is `Lost` because
    /// the one-second rule closed its link (the holder still holds the node, so "retry" is not
    /// advice and the person is told which process to close), otherwise [`Failed::Down`].
    pub(crate) fn down_failure(&self) -> Failed {
        let table = self.table.lock();
        if table.half_handed {
            return Failed::Refused(Failure::Heap(super::demote::failed_inside()));
        }
        match (&table.phase, &table.hung) {
            (Phase::Lost, Some(hung)) => Failed::Hung(hung.text.clone()),
            _ => Failed::Down(if table.handover {
                HANDOVER
            } else {
                REATTACHING
            }),
        }
    }

    /// How a call ends that was in flight when `conn` was lost: as the hung holder when the loss
    /// is the one-second rule's (another call fired it), otherwise [`Failed::Lost`].
    fn lost_failure(&self, conn: &Conn) -> Failed {
        match &self.table.lock().hung {
            Some(hung) if hung.epoch == conn.epoch => Failed::Hung(hung.text.clone()),
            _ => Failed::Lost,
        }
    }

    /// Send the request `make` builds under a new id and wait for its answer.
    pub(crate) async fn call(
        &self,
        make: impl FnOnce(u64) -> Record,
        blob: Option<Bytes>,
        expect: Expect,
        lane: Lane,
        bound: Bound,
    ) -> Result<Answer, Failed> {
        self.call_as(Caller::User, make, blob, expect, lane, bound)
            .await
    }

    /// [`Self::call`] for `access`: the node's own `rebind` calls while it is staging.
    pub(crate) async fn call_as(
        &self,
        access: Caller,
        make: impl FnOnce(u64) -> Record,
        blob: Option<Bytes>,
        expect: Expect,
        lane: Lane,
        bound: Bound,
    ) -> Result<Answer, Failed> {
        // The link this call is made on: if the node moves to another, this one's queue is closed
        // and the call ends as lost, never sent to the new holder.
        let conn = self.conn.load_full();
        let (tx, rx) = oneshot::channel();
        let req = self.alloc_req();
        let entry = Pending::Call(CallEntry {
            tx,
            expect,
            kept: Vec::new(),
            spaces: Vec::new(),
            octets: 0,
            records: 0,
        });
        if !self.register_as(access, req, entry) {
            return Err(self.down_failure());
        }
        let _forget = Forget { shared: self, req };
        let record = make(req).encode().map_err(Failed::Encode)?;
        let out = Out { record, blob };
        let run = async {
            let pushed = match lane {
                Lane::Urgent => conn.outbox.push_urgent(out),
                Lane::Bulk => conn.outbox.push_bulk(out).await,
            };
            if !pushed {
                return Err(self.lost_failure(&conn));
            }
            rx.await.map_err(|_| self.lost_failure(&conn))
        };
        let reply = match bound {
            Bound::Unbounded => run.await?,
            Bound::Ordinary => match tokio::time::timeout(CALL_BOUND, run).await {
                Ok(reply) => reply?,
                Err(_) => {
                    // The holder does not answer: say so to the link, and to the caller.
                    let text = Self::hung_text(&conn);
                    // Before the close, so that every call the loss ends and every call made
                    // after it finds the holder named.
                    {
                        let mut table = self.table.lock();
                        if table.epoch == conn.epoch {
                            table.hung = Some(Hung {
                                epoch: conn.epoch,
                                text: text.clone(),
                            });
                        }
                    }
                    conn.link.close(CloseWhy::Silent);
                    return Err(Failed::Hung(text));
                }
            },
        };
        match reply {
            Reply::Answer(answer) => Ok(answer),
            Reply::Refused(refused) => Err(Failed::Refused(refused.failure())),
        }
    }

    // -- The loss of the link --------------------------------------------------------------------

    /// The link of connection `epoch` is lost: see [`Self::lose_if`]. A loss of a link the node
    /// has left (a rebind moved it on) says nothing of the node and is ignored.
    pub(crate) fn lose(&self, epoch: u64, lost: LinkLost) {
        self.lose_if(Some(epoch), lost);
    }

    /// The link is lost (of connection `epoch` when given): calls in flight are over (their
    /// receivers end and answer the unknown-outcome text), the queries of an `ask` end with the
    /// holder-lost reason, what waits for a first answer ends, the queues are closed, and `lost`
    /// resolves. Streams and servings stay in the table: they are what a holder reached again
    /// takes up.
    pub(crate) fn lose_if(&self, epoch: Option<u64>, lost: LinkLost) {
        let (serves, answers, conn) = {
            let mut table = self.table.lock();
            if epoch.is_some_and(|epoch| epoch != table.epoch) {
                return;
            }
            if matches!(table.phase, Phase::Lost | Phase::Promoted(_)) {
                return;
            }
            table.phase = Phase::Lost;
            table
                .map
                .retain(|_, pending| !matches!(pending, Pending::Call(_)));
            let mut serves = Vec::new();
            let mut gone = Vec::new();
            for (req, pending) in &table.map {
                match pending {
                    Pending::Serve(route) => serves.push(route.clone()),
                    Pending::Answers(_) => gone.push(*req),
                    Pending::Call(_) | Pending::Kept(_) | Pending::Read(_) => {}
                }
            }
            let answers: Vec<AnswersRoute> = gone
                .into_iter()
                .filter_map(|req| match table.map.remove(&req) {
                    Some(Pending::Answers(route)) => Some(route),
                    _ => None,
                })
                .collect();
            (serves, answers, self.conn.load_full())
        };
        for route in serves {
            route.lost();
        }
        for route in answers {
            route.lost();
        }
        // What no holder can cover is worthless to a verified receiver: the app's channels stop
        // sealing, and the next `emit` opens new ones (SHAPES-RING §6.8).
        self.chan.end_all(super::channel::Ended::Lost);
        conn.outbox.close();
        conn.link.close(CloseWhy::Normal);
        self.lost.send_replace(Some(lost));
    }

    /// The holder broke the protocol: the link is closed, and says why.
    pub(crate) fn fault(&self, why: String) {
        tracing::warn!("the holder broke the attach protocol: {why}");
        self.conn.load().link.close(CloseWhy::Protocol(why));
    }

    /// The holder broke the protocol (as [`Self::fault`], for a caller that holds a `&str`).
    pub(crate) fn protocol_fault(&self, why: &str) {
        self.fault(why.to_owned());
    }

    /// The loss, once there is one.
    async fn wait_lost(&self) -> LinkLost {
        let mut rx = self.lost.subscribe();
        match rx.wait_for(Option::is_some).await {
            Ok(lost) => lost.clone().expect("waited for a loss"),
            // The sender is in `self`: this is not reached while `self` is.
            Err(_) => LinkLost {
                why: super::link::LostWhy::Closed,
            },
        }
    }

    // -- What the reader does with a record --------------------------------------------------

    fn dispatch(self: &Arc<Self>, record: Record, blob: Option<Blob>) {
        match record {
            Record::Refused(r) => self.on_refused(r),
            Record::Done(r) => self.on_done(r),
            Record::SpaceIs(r) => self.answer(r.req, Answer::SpaceIs(r.space)),
            Record::CodeIs(r) => self.answer(r.req, Answer::CodeIs(r.code)),
            Record::Verified(r) => self.answer(r.req, Answer::Verified(Box::new(r.answer))),
            Record::Forgotten(r) => self.answer(r.req, Answer::Forgotten(r.forgotten)),
            Record::KeptIs(r) => self.on_kept_is(r, blob),
            Record::SpacesAre(r) => self.on_spaces_are(r),
            Record::Item(r) => self.on_item(r, blob),
            Record::Notice(r) => self.on_notice(r),
            Record::Question(q) => self.on_question(q),
            Record::SpaceState(s) => self.on_state(s.space, s.state),
            // The state that follows says what the grant changed.
            Record::GrantChanged(_) => {}
            // No new call starts: the link is going, and a holder is looked for.
            Record::HolderLeaving => self.holder_leaving(),
            // R9's writing half: the answers of a `CHAN_OPEN` and of each `CKPT_SIGN` go to the
            // call that waits; the rest is the holder's word about a channel of this node.
            Record::ChanOpened(r) => {
                let req = r.req;
                self.answer(req, Answer::Opened(Box::new(r)));
            }
            Record::CkptSigned(r) => self.answer(r.req, Answer::Signed(r.signature)),
            Record::CkptRefused(r) => self.answer(r.req, Answer::CkptRefused(r)),
            Record::ChanStateAsk(r) => self.chan.state_ask(self, r),
            Record::ReceiverAdded(r) => self.chan.receiver_added(self, r),
            Record::Rekey(r) => self.chan.rekey(self, r),
            Record::ChanEnd(r) => self.chan.ended_by_holder(self, r),
            // R9's reading half: a session the holder names for a listener, its key, its end.
            Record::ReadOpened(r) => self.reader.opened(self, r),
            Record::ReadRekey(r) => self.reader.rekeyed(r),
            Record::ReadEnd(r) => self.reader.ended(self, r),
            // What only an app sends, and the connection's own first records.
            Record::Hello(_)
            | Record::Welcome(_)
            | Record::Bye
            | Record::Put(_)
            | Record::PutMany(_)
            | Record::Kept(_)
            | Record::KeptEntry(_)
            | Record::Earlier(_)
            | Record::Forget(_)
            | Record::Watch(_)
            | Record::Unwatch(_)
            | Record::Serve(_)
            | Record::Reply(_)
            | Record::Create(_)
            | Record::Invite(_)
            | Record::Join(_)
            | Record::Spaces(_)
            | Record::Open(_)
            | Record::Change(_)
            | Record::Release(_)
            | Record::Unserve(_)
            | Record::Verify(_)
            | Record::ChanOpen(_)
            | Record::ChanState(_)
            | Record::CkptSign(_)
            | Record::ChanClose(_)
            | Record::ReadOpen(_)
            | Record::Evidence(_)
            | Record::ReadClose(_) => self.fault(format!(
                "{} is a record an app sends, and the holder sent it: the holder and this \
                 library do not speak the same protocol",
                record.name()
            )),
        }
    }

    /// An answer for the call under `req`.
    fn answer(&self, req: u64, answer: Answer) {
        let entry = {
            let mut table = self.table.lock();
            match table.map.get(&req) {
                Some(Pending::Call(c)) if c.expect == answer.expected() => table.map.remove(&req),
                Some(Pending::Call(c)) => {
                    let (want, got) = (c.expect, answer.expected());
                    drop(table);
                    return self.fault(format!(
                        "the holder answered request {req}, which waits for {want:?}, with {got:?}"
                    ));
                }
                _ => None,
            }
        };
        match entry {
            Some(Pending::Call(c)) => {
                let _ = c.tx.send(Reply::Answer(answer));
            }
            _ => self.drop_reply(req),
        }
    }

    fn drop_reply(&self, req: u64) {
        self.dropped.fetch_add(1, Ordering::AcqRel);
        tracing::debug!("a record for request {req} was dropped: the table holds no such request");
    }

    fn on_refused(&self, refused: Refused) {
        let req = refused.req;
        match self.unregister(req) {
            Some(Pending::Call(c)) => {
                let _ = c.tx.send(Reply::Refused(refused));
            }
            Some(Pending::Kept(route)) => route.refused(refused.failure()),
            Some(Pending::Answers(route)) => route.refused(refused.failure()),
            Some(Pending::Serve(route)) => route.refused(refused.failure()),
            Some(Pending::Read(route)) => route.refused(self, req, &refused.failure()),
            None => self.drop_reply(req),
        }
    }

    fn on_done(&self, done: Done) {
        let req = done.req;
        let mut table = self.table.lock();
        match table.map.get(&req) {
            Some(Pending::Call(c)) if c.expect == Expect::Done => {
                let Some(Pending::Call(c)) = table.map.remove(&req) else {
                    return;
                };
                drop(table);
                let _ = c.tx.send(Reply::Answer(Answer::Done(done)));
            }
            Some(Pending::Call(c)) => {
                let want = c.expect;
                drop(table);
                self.fault(format!(
                    "the holder answered request {req}, which waits for {want:?}, with DONE"
                ));
            }
            // A stream the holder ends.
            Some(Pending::Kept(_) | Pending::Answers(_)) => {
                let route = table.map.remove(&req);
                drop(table);
                match route {
                    Some(Pending::Kept(route)) => route.done(),
                    Some(Pending::Answers(route)) => route.done(),
                    _ => {}
                }
            }
            // The first answer of a `SERVE`: registered.
            Some(Pending::Serve(route)) => {
                let route = route.clone();
                drop(table);
                route.registered();
            }
            // The holder answers a `READ_OPEN` with `READ_OPENED`s and a refusal, never `DONE`.
            Some(Pending::Read(_)) | None => {
                drop(table);
                self.drop_reply(req);
            }
        }
    }

    fn on_kept_is(&self, r: wire::KeptIs, blob: Option<Blob>) {
        let req = r.req;
        let mut table = self.table.lock();
        let Some(Pending::Call(c)) = table.map.get_mut(&req) else {
            drop(table);
            return self.drop_reply(req);
        };
        if c.expect != Expect::Kept {
            let want = c.expect;
            drop(table);
            return self.fault(format!(
                "the holder answered request {req}, which waits for {want:?}, with KEPT_IS"
            ));
        }
        // A record names at most one blob: the item whose value is one takes it.
        let mut blob = blob;
        for item in r.items {
            let size = match &item.value {
                wire::Value::Inline(bytes) => bytes.len(),
                wire::Value::Blob(n) => usize::try_from(*n).unwrap_or(usize::MAX),
            };
            c.octets = c
                .octets
                .saturating_add(size.saturating_add(REPLY_ITEM_OVERHEAD));
            let taken = match item.value {
                wire::Value::Blob(_) => blob.take(),
                wire::Value::Inline(_) => None,
            };
            c.kept.push((item, taken));
        }
        c.records += 1;
        if c.octets > REPLY_OCTETS_MAX || c.records > REPLY_RECORDS_MAX {
            table.map.remove(&req);
            drop(table);
            return self.fault(format!(
                "the holder's reply to request {req} (KEPT_IS with A_MORE) passed the app's bound \
                 of {REPLY_OCTETS_MAX} octets or {REPLY_RECORDS_MAX} records"
            ));
        }
        if r.more {
            return;
        }
        let Some(Pending::Call(c)) = table.map.remove(&req) else {
            return;
        };
        drop(table);
        let _ = c.tx.send(Reply::Answer(Answer::Kept(c.kept)));
    }

    fn on_spaces_are(&self, r: wire::SpacesAre) {
        let req = r.req;
        let mut table = self.table.lock();
        let Some(Pending::Call(c)) = table.map.get_mut(&req) else {
            drop(table);
            return self.drop_reply(req);
        };
        if c.expect != Expect::Spaces {
            let want = c.expect;
            drop(table);
            return self.fault(format!(
                "the holder answered request {req}, which waits for {want:?}, with SPACES_ARE"
            ));
        }
        let octets: usize = r
            .spaces
            .iter()
            .map(|s| {
                16 + s
                    .components()
                    .iter()
                    .map(|c| 4 + c.value.len())
                    .sum::<usize>()
            })
            .sum();
        c.octets = c.octets.saturating_add(octets);
        c.records += 1;
        c.spaces.extend(r.spaces);
        if c.octets > REPLY_OCTETS_MAX || c.records > REPLY_RECORDS_MAX {
            table.map.remove(&req);
            drop(table);
            return self.fault(format!(
                "the holder's reply to request {req} (SPACES_ARE with A_MORE) passed the app's \
                 bound of {REPLY_OCTETS_MAX} octets or {REPLY_RECORDS_MAX} records"
            ));
        }
        if r.more {
            return;
        }
        let Some(Pending::Call(c)) = table.map.remove(&req) else {
            return;
        };
        drop(table);
        let _ = c.tx.send(Reply::Answer(Answer::Spaces(c.spaces)));
    }

    fn on_item(self: &Arc<Self>, r: wire::ItemRecord, blob: Option<Blob>) {
        enum Route {
            Kept(KeptRoute),
            Answers(AnswersRoute),
        }
        let req = r.req;
        let route = match self.table.lock().map.get(&req) {
            Some(Pending::Kept(route)) => Some(Route::Kept(route.clone())),
            Some(Pending::Answers(route)) => Some(Route::Answers(route.clone())),
            _ => None,
        };
        match route {
            Some(Route::Kept(route)) => route.item(self, r, blob),
            Some(Route::Answers(route)) => route.item(self, r),
            None => self.drop_reply(req),
        }
    }

    fn on_notice(self: &Arc<Self>, r: wire::NoticeRecord) {
        enum Route {
            Kept(KeptRoute),
            Answers(AnswersRoute),
        }
        let req = r.req;
        let route = match self.table.lock().map.get(&req) {
            Some(Pending::Kept(route)) => Some(Route::Kept(route.clone())),
            Some(Pending::Answers(route)) => Some(Route::Answers(route.clone())),
            _ => None,
        };
        match route {
            Some(Route::Kept(route)) => route.notice(self, r.notice),
            Some(Route::Answers(route)) => route.notice(self, r.notice),
            None => self.drop_reply(req),
        }
    }

    fn on_question(self: &Arc<Self>, q: wire::Question) {
        let req = q.req;
        let route = match self.table.lock().map.get(&req) {
            Some(Pending::Serve(route)) => Some(route.clone()),
            _ => None,
        };
        match route {
            Some(route) => route.question(self, q),
            None => self.drop_reply(req),
        }
    }

    fn on_state(&self, space: Name, body: SpaceStateBody) {
        let cell = self.registry.lock().get(&space).and_then(Weak::upgrade);
        if let Some(attached) = cell.as_deref().and_then(SpaceCell::attached) {
            attached.mirror().apply(body);
            return;
        }
        // No cell yet: the answer that names the space (`CREATE`, `JOIN`) comes next.
        let mut pending = self.pending.lock();
        pending.retain(|(name, _)| name != &space);
        pending.push_back((space, body));
        while pending.len() > PENDING_STATES {
            pending.pop_front();
        }
    }

    // -- Spaces ----------------------------------------------------------------------------------

    /// The live cell of `space`: open at the holder (the holder answered its `OPEN`), or held
    /// since this process was promoted.
    pub(crate) fn live(&self, space: &Name) -> Option<Arc<SpaceCell>> {
        let cell = self.registry.lock().get(space).and_then(Weak::upgrade)?;
        match cell.attached() {
            Some(attached) if !attached.is_live() => None,
            _ => Some(cell),
        }
    }

    /// The node of this process, once it was promoted: `None` before. An error when that node
    /// has stopped.
    pub(crate) fn promoted(&self) -> Option<Result<NodeHandle, HeapError>> {
        let Phase::Promoted(node) = &self.table.lock().phase else {
            return None;
        };
        Some(match node.upgrade() {
            Some(inner) => Ok(NodeHandle::of(inner)),
            None => Err(HeapError::Local {
                reason: "the node this process was promoted to hold has stopped: start the \
                         node again, or restart the app"
                    .into(),
            }),
        })
    }

    pub(crate) fn insert_cell(&self, space: &Name, cell: &Arc<SpaceCell>) {
        self.registry
            .lock()
            .insert(space.clone(), Arc::downgrade(cell));
    }

    /// A space's last handle is gone: its entry goes, unless a newer cell took its place.
    pub(crate) fn forget_cell(&self, space: &Name) {
        let mut registry = self.registry.lock();
        if registry
            .get(space)
            .is_some_and(|cell| cell.strong_count() == 0)
        {
            registry.remove(space);
        }
    }

    /// Tell the holder this app holds the space no longer.
    pub(crate) fn release(&self, space: &Name) {
        self.send_control(Record::Release(wire::Release {
            space: space.clone(),
        }));
    }

    /// Whether the node has seen the link lost: what the tests wait for.
    #[cfg(test)]
    pub(crate) fn dropped_records(&self) -> u64 {
        self.dropped.load(Ordering::Acquire)
    }

    /// How many requests the table holds.
    #[cfg(test)]
    pub(crate) fn requests(&self) -> usize {
        self.table.lock().map.len()
    }
}

/// Takes a call's entry out of the table when the call ends, answered or not.
struct Forget<'a> {
    shared: &'a Shared,
    req: u64,
}

impl Drop for Forget<'_> {
    fn drop(&mut self) {
        self.shared.unregister(self.req);
    }
}

/// An attached app's node: it opens, makes and joins spaces through the holder, and its
/// [`Heap`]s call the holder.
///
/// It is the attached counterpart of `Node` for the calls an app makes. What belongs to the
/// holder (following a space, flushing, closing the node, the trust calls) is not offered.
#[derive(Clone)]
pub struct AttachedNode {
    pub(crate) shared: Arc<Shared>,
}

impl std::fmt::Debug for AttachedNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttachedNode")
            .field("app", &self.shared.config.app)
            .finish_non_exhaustive()
    }
}

impl AttachedNode {
    /// An attached node over `link`, which is welcomed already: its reader and writer tasks start
    /// at once (call it inside a Tokio runtime). Dropping the last clone of the node, and every
    /// handle, `Items` and `Serving` made through it, closes the link.
    pub fn new(link: Arc<dyn AttachLink>, config: AttachedConfig) -> AttachedNode {
        let node = AttachedNode::assemble(link, config, Phase::Live, None);
        let conn = node.shared.conn.load_full();
        conn.start(&node.shared);
        node
    }

    /// The node of a process that handed its own node over ([`Node::demote`](crate::Node::demote)):
    /// `Lost` from the start, with no link and no tasks, and the calls it refuses say the holder is
    /// being handed over. [`Self::rebind`] gives it its link.
    pub(crate) fn handed_over(config: AttachedConfig) -> AttachedNode {
        let link: Arc<dyn AttachLink> = Arc::new(NoLink::new());
        let node = AttachedNode::assemble(link, config, Phase::Lost, Some(NoLink::gone()));
        node.shared.table.lock().handover = true;
        node.shared.conn.load().outbox.close();
        node
    }

    fn assemble(
        link: Arc<dyn AttachLink>,
        config: AttachedConfig,
        phase: Phase,
        lost: Option<LinkLost>,
    ) -> AttachedNode {
        let conn = Arc::new(Conn {
            epoch: 1,
            outbox: Arc::new(Outbox::new(Arc::clone(&link))),
            link,
        });
        let shared = Arc::new(Shared {
            config,
            conn: ArcSwap::from(conn),
            table: Mutex::new(Table {
                epoch: 1,
                phase,
                ..Table::default()
            }),
            transition: tokio::sync::Mutex::new(()),
            next_req: AtomicU64::new(1),
            lost: watch::Sender::new(lost),
            registry: Mutex::new(HashMap::new()),
            pending: Mutex::new(VecDeque::new()),
            gate: tokio::sync::Mutex::new(()),
            dropped: AtomicU64::new(0),
            reopened: AtomicU64::new(0),
            questions: AtomicUsize::new(0),
            questions_dropped: AtomicU64::new(0),
            handed: Mutex::new(None),
            chan: super::channel::ChanNode::new(),
            reader: super::reader::Reader::new(),
        });
        AttachedNode { shared }
    }

    /// The space `space` as a handle, opened at the holder: the holder pushes its state before it
    /// answers, so the handle answers `members()` and the rest at once. Opening a space this node
    /// holds a handle on gives that handle's cell again. The holder answers a space the grant
    /// does not name as one that does not exist ([`HeapError::NotAllowed`]).
    ///
    /// # Errors
    ///
    /// What the holder refuses with, rebuilt as the variant it sent; [`HeapError::NotReady`]
    /// while the holder is being reattached.
    pub async fn open(&self, space: &Name) -> Result<Heap, HeapError> {
        let shared = &self.shared;
        let _gate = shared.gate.lock().await;
        if let Some(cell) = shared.live(space) {
            return Ok(Heap::of_cell(cell));
        }
        if let Some(node) = shared.promoted() {
            return node?.open(space).await;
        }
        let attached = AttachedSpace::new(shared, space.clone());
        let cell = SpaceCell::of_attached(attached.clone());
        shared.insert_cell(space, &cell);
        let answer = shared
            .call(
                |req| {
                    Record::Open(Open {
                        req,
                        space: space.clone(),
                    })
                },
                None,
                Expect::SpaceIs,
                Lane::Urgent,
                Bound::Ordinary,
            )
            .await
            .map_err(|f| f.heap_read(space))?;
        let Answer::SpaceIs(named) = answer else {
            return Err(self.confused("OPEN"));
        };
        if &named != space {
            shared.fault(format!("the holder opened {named} for an OPEN of {space}"));
            return Err(self.confused("OPEN"));
        }
        attached.opened().map_err(|e| {
            shared.fault(e.clone());
            HeapError::Local { reason: e }
        })?;
        Ok(Heap::of_cell(cell))
    }

    /// Make a space the holder way, with `share` (1 private, 2 shared, 3 public: the person's
    /// program names the three and mints the name), and open it. The app owns it.
    ///
    /// # Errors
    ///
    /// As [`Self::open`]; `TooMany` and `Local` when the space was made and the app's right on it
    /// could not be recorded (the person can still allow the app in the space).
    pub async fn create(&self, share: u8) -> Result<Heap, HeapError> {
        self.refuse_when_promoted("create")?;
        let _gate = self.shared.gate.lock().await;
        let answer = self
            .shared
            .call(
                |req| {
                    Record::Create(wire::Create {
                        req,
                        sharing: share,
                    })
                },
                None,
                Expect::SpaceIs,
                Lane::Urgent,
                Bound::Unbounded,
            )
            .await
            .map_err(|f| f.heap(&Name::root(), Access::Make))?;
        self.adopt(answer, "CREATE")
    }

    /// Join the space an invitation `code` leads to, and open it. The app owns it; the code is
    /// used up.
    ///
    /// # Errors
    ///
    /// As [`Self::create`]; the holder's refusal of a code that is no invitation.
    pub async fn join(&self, code: &str) -> Result<Heap, HeapError> {
        self.refuse_when_promoted("join")?;
        let _gate = self.shared.gate.lock().await;
        let answer = self
            .shared
            .call(
                |req| {
                    Record::Join(wire::Join {
                        req,
                        code: code.to_owned(),
                    })
                },
                None,
                Expect::SpaceIs,
                Lane::Urgent,
                Bound::Unbounded,
            )
            .await
            .map_err(|f| f.heap(&Name::root(), Access::Make))?;
        self.adopt(answer, "JOIN")
    }

    /// An invitation code to `space`, from `offer` (the holder defaults and clamps what it
    /// leaves out). The app must own the space.
    ///
    /// # Errors
    ///
    /// [`HeapError::NotAllowed`] for a heap that is not attached through this node, and for a
    /// grant below own; what the holder refuses with otherwise.
    pub async fn invite(&self, space: &Heap, offer: OfferRequest) -> Result<String, HeapError> {
        self.refuse_when_promoted("invite")?;
        let attached = space
            .cell()
            .attached()
            .filter(|a| a.on(&self.shared))
            .ok_or_else(|| HeapError::BadRequest {
                why: "this Heap is not attached through this node: invite from the node that \
                      opened it"
                    .into(),
            })?;
        attached.invite(offer).await
    }

    /// The spaces open at the holder that the app's grant names.
    pub async fn spaces(&self) -> Result<Vec<Name>, HeapError> {
        if let Some(node) = self.shared.promoted() {
            return node.map(|node| node.inner.member_spaces());
        }
        let answer = self
            .shared
            .call(
                |req| Record::Spaces(Spaces { req }),
                None,
                Expect::Spaces,
                Lane::Urgent,
                Bound::Ordinary,
            )
            .await
            .map_err(|f| f.heap_read(&Name::root()))?;
        match answer {
            Answer::Spaces(spaces) => Ok(spaces),
            _ => Err(self.confused("SPACES")),
        }
    }

    /// The handle this process holds on `space`, if it holds one (a handle made by [`Self::open`],
    /// [`Self::create`] or [`Self::join`] that has not been dropped, with its clones and every
    /// `Items` and `Serving` of it).
    pub fn space(&self, space: &Name) -> Option<Heap> {
        if let Some(cell) = self.shared.live(space) {
            return Some(Heap::of_cell(cell));
        }
        self.shared.promoted()?.ok()?.space(space)
    }

    /// Resolves with the loss when the link is lost, for any reason: the holder went away, did not
    /// answer in time, or broke the protocol. Calls in flight have answered by then. After
    /// [`Self::rebind`] succeeds the node is live again and this waits for the loss of the new
    /// link; after [`Self::promote`] there is no link and it waits for ever.
    pub async fn lost(&self) -> LinkLost {
        self.shared.wait_lost().await
    }

    /// Give this node the host that makes the rings of the channels it writes
    /// ([`CarrierHost::offer_delegated`](crate::CarrierHost::offer_delegated)): without one,
    /// `Heap::emit` answers `Local` and says so. A second call replaces the first; channels
    /// already open keep the ring they have.
    pub fn attach_ring_host(&self, host: Arc<dyn crate::CarrierHost>) {
        self.shared.chan.attach_host(host);
    }

    /// The handle for the space that the holder's answer to `CREATE` or `JOIN` names: the state it
    /// pushed first is held for it.
    fn adopt(&self, answer: Answer, what: &str) -> Result<Heap, HeapError> {
        let shared = &self.shared;
        let Answer::SpaceIs(space) = answer else {
            return Err(self.confused(what));
        };
        if let Some(cell) = shared.live(&space) {
            return Ok(Heap::of_cell(cell));
        }
        let body = {
            let mut pending = shared.pending.lock();
            let at = pending.iter().position(|(name, _)| name == &space);
            at.and_then(|at| pending.remove(at)).map(|(_, body)| body)
        };
        let Some(body) = body else {
            shared.fault(format!(
                "the holder answered {what} with {space} and no state of it"
            ));
            return Err(self.confused(what));
        };
        let attached = AttachedSpace::new(shared, space.clone());
        attached.mirror().apply(body);
        let cell = SpaceCell::of_attached(attached.clone());
        shared.insert_cell(&space, &cell);
        attached
            .opened()
            .map_err(|e| HeapError::Local { reason: e })?;
        Ok(Heap::of_cell(cell))
    }

    pub(crate) fn confused(&self, what: &str) -> HeapError {
        HeapError::Local {
            reason: format!(
                "the holder answered {what} with a record that does not answer it, and the link \
                 was closed: report it"
            ),
        }
    }

    /// The refusal of `what` once this process holds the node: making, joining and inviting go
    /// through the holder's policy (`HolderSpaces`), which an attached node has not.
    fn refuse_when_promoted(&self, what: &str) -> Result<(), HeapError> {
        match self.shared.promoted() {
            None => Ok(()),
            Some(Err(e)) => Err(e),
            Some(Ok(_)) => Err(HeapError::BadRequest {
                why: format!(
                    "this process holds the node now (it was promoted), so `{what}` is the \
                     holder's: make, join and invite through the program that holds the node \
                     (its `HolderSpaces`), and open the space here with `open`"
                ),
            }),
        }
    }

    /// The shared state of the node: what the tests look at.
    #[cfg(test)]
    pub(crate) fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }
}

/// The reader task of one connection: every record of its link, until it is lost or the node is
/// gone. A record that arrives after the node moved to another link is dropped.
pub(crate) async fn read_loop(shared: Weak<Shared>, conn: Arc<Conn>) {
    loop {
        let received = match conn.link.recv().await {
            Ok(received) => received,
            Err(lost) => {
                if let Some(shared) = shared.upgrade() {
                    shared.lose(conn.epoch, lost);
                }
                return;
            }
        };
        let Some(shared) = shared.upgrade() else {
            return;
        };
        if shared.conn.load().epoch != conn.epoch {
            return;
        }
        // Another block's record (R19): its handler's, never the node's dispatch. A type of
        // ndn-heap's own block never gets here (`ExtraBlock::claims`).
        if let Some(extra) = &shared.config.extra
            && extra.owns(&received.record)
        {
            if received.blob.is_some() {
                shared.protocol_fault(
                    "a blob came with a record of the extra block, which carries none",
                );
                continue;
            }
            let to: Weak<Conn> = Arc::downgrade(&conn);
            extra.hand(received.record, conn.link.peer(), to, false);
            continue;
        }
        match wire::open(received) {
            Ok(None) => {}
            Ok(Some(opened)) => shared.dispatch(opened.record, opened.blob),
            Err(e) => shared.fault(format!("a record of the holder does not decode: {e}")),
        }
    }
}

/// The replies of the extra block's handler: this link's urgent output, refused once the link is
/// over (a rebind's new link never carries them).
impl Urgent for Conn {
    fn urgent(&self, record: Bytes) -> Result<(), HeapError> {
        if self.outbox.push_urgent(Out { record, blob: None }) {
            Ok(())
        } else {
            Err(connection_over())
        }
    }

    /// The node counts no record of the extra block in flight (`hand` uncharged): nothing to
    /// release.
    fn release(&self) {}

    /// The node counts no notices: a release always holds.
    fn take_notices(&self) -> bool {
        true
    }

    fn drop_notices(&self) {}
}

/// The writer task of one connection: what calls and drops queued, urgent first, until the link
/// is lost.
pub(crate) async fn write_loop(shared: Weak<Shared>, conn: Arc<Conn>) {
    while let Some(out) = conn.outbox.next().await {
        let sent = match out.blob {
            Some(blob) => conn.link.send_with_blob(out.record, blob).await,
            None => conn.link.send(out.record).await,
        };
        if let Err(lost) = sent {
            if let Some(shared) = shared.upgrade() {
                shared.lose(conn.epoch, lost);
            }
            return;
        }
    }
}

//! The public types of the verbs: what `Heap::emit` takes and refuses, and what a receiver's
//! `Items` yields (docs/specs/channel.md, Modes and The verbs: put, emit, get).
//!
//! One place declares them so the sender (`emit`) and the receiver (`get`) agree: the options, the
//! modes, the error with its [`NextStep`], and the item a receiver gets.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_foundation_types::Name;

use super::sessions::EndReason;
use super::wire::ChannelMode;
use crate::error::{NextStep, Refusal};
use crate::log::{Alert, Members};
use crate::query::{Answered, Ask, QueryError};
use crate::register::EntryId;
use crate::wire::EpochId;

/// The longest stand lifetime: one hour.
pub const STAND_MAX: Duration = Duration::from_secs(3600);

/// The most standing names one channel holds.
pub const STANDING_NAMES_MAX: usize = 256;

/// The most octets of standing payloads one channel holds.
pub const STANDING_BYTES_MAX: usize = 64 * 1024;

/// What a receiver of `get` wants: one path or everything under a prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Select {
    /// This path exactly.
    Path(Name),
    /// This path and everything below it (the empty name: everything).
    Prefix(Name),
}

impl Select {
    /// Whether a kept value or an emission at `path` is wanted.
    pub fn matches(&self, path: &Name) -> bool {
        match self {
            Select::Path(want) => path == want,
            Select::Prefix(prefix) => path.has_prefix(prefix),
        }
    }
}

/// What a `Window` channel's sender keeps and replays to a joiner: the least of the three limits
/// holds. Clamped to [`Window::MAX`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    /// The most messages kept.
    pub messages: usize,
    /// The most payload octets kept.
    pub bytes: usize,
    /// How long a message stays in the window.
    pub age: Duration,
}

impl Window {
    /// The default: the last 256 messages, 1 MiB, 10 s, whichever is least.
    pub const DEFAULT: Window = Window {
        messages: 256,
        bytes: 1 << 20,
        age: Duration::from_secs(10),
    };

    /// The most a window may be asked to keep: 4,096 messages, 16 MiB, 5 minutes.
    pub const MAX: Window = Window {
        messages: 4_096,
        bytes: 16 << 20,
        age: Duration::from_secs(300),
    };

    /// This window with each limit at most [`Window::MAX`]'s (a larger one is clamped, not refused)
    /// and at least one message and one octet.
    pub fn clamped(self) -> Window {
        Window {
            messages: self.messages.clamp(1, Self::MAX.messages),
            bytes: self.bytes.clamp(1, Self::MAX.bytes),
            age: self.age.min(Self::MAX.age).max(Duration::from_millis(1)),
        }
    }
}

impl Default for Window {
    fn default() -> Self {
        Window::DEFAULT
    }
}

/// How an emission travels and what it guarantees.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Mode {
    /// The newest per name; an older message is never delivered after a newer; loss is allowed;
    /// never blocks. The default.
    #[default]
    Latest,
    /// Every message, in the channel's order, or a visible gap; on the stream.
    Reliable,
    /// [`Mode::Reliable`] plus a replayable history a joiner asks for.
    Window(Window),
}

impl Mode {
    /// The channel mode a message of this mode goes to.
    pub(crate) fn channel(&self) -> ChannelMode {
        match self {
            Mode::Latest => ChannelMode::Latest,
            Mode::Reliable => ChannelMode::Reliable,
            Mode::Window(_) => ChannelMode::Window,
        }
    }
}

/// What a sender does when the local queue is full.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Congestion {
    /// Drop the oldest queued message and count it. For [`Mode::Latest`] the only choice: a newer
    /// emission replaces an unsent older one of its name.
    #[default]
    Drop,
    /// Wait for queue room (`emit().await` is pending until there is). Not for [`Mode::Latest`].
    Block,
}

/// What `Heap::emit` is given besides the path and the bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct EmitOptions {
    /// How it travels; [`Mode::Latest`] by default.
    pub mode: Mode,
    /// Let this emission stand for a receiver that joins later, for this long (at most
    /// [`STAND_MAX`]): the sender holds the last emission of the path and replays it to a new
    /// session as the first frames after it starts. At most [`STANDING_NAMES_MAX`] names and
    /// [`STANDING_BYTES_MAX`] octets per channel. `None`: nothing stands, and an earlier standing
    /// value of the path is dropped (the last emission of a path is the one that stands).
    pub stand: Option<Duration>,
    /// What to do when the queue is full. The default [`Congestion::Drop`] is the default of
    /// `Latest` only: [`EmitOptions::reliable`] and [`EmitOptions::window`] say
    /// [`Congestion::Block`].
    pub congestion: Congestion,
}

impl EmitOptions {
    /// `Latest`, never blocking: the default.
    pub fn latest() -> Self {
        Self::default()
    }

    /// `Reliable`, blocking when the queue is full.
    pub fn reliable() -> Self {
        Self {
            mode: Mode::Reliable,
            stand: None,
            congestion: Congestion::Block,
        }
    }

    /// `Window` keeping `window`, blocking when the queue is full.
    pub fn window(window: Window) -> Self {
        Self {
            mode: Mode::Window(window),
            stand: None,
            congestion: Congestion::Block,
        }
    }

    /// The same, standing for `lifetime` (see [`EmitOptions::stand`]).
    pub fn standing(mut self, lifetime: Duration) -> Self {
        self.stand = Some(lifetime);
        self
    }

    /// The same with `congestion`.
    pub fn on_congestion(mut self, congestion: Congestion) -> Self {
        self.congestion = congestion;
        self
    }
}

/// Why `Heap::emit` refused. [`EmitError::next`] says what to do. A sender with no receiver is
/// **not** an error: it sends nothing and returns at once.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EmitError {
    /// This device is no writer of the space: only a writer's device emits.
    #[error("this device may not emit in {space}: {why}")]
    NotWriter {
        /// The space.
        space: Name,
        /// Why, and what to do.
        why: String,
    },
    /// The space is not open here as a member, or its record is not held yet.
    #[error("{space} is not ready for live data: {why}; try again later, unchanged")]
    NotReady {
        /// The space.
        space: Name,
        /// Why.
        why: String,
    },
    /// Something is over a limit.
    #[error(
        "{what}: {size} is over the limit of {max}; send less (split the message, emit fewer \
         names, or stand fewer values)"
    )]
    TooLarge {
        /// What is over its limit.
        what: &'static str,
        /// How much was asked.
        size: usize,
        /// The limit.
        max: usize,
    },
    /// The local queue is full of what cannot be dropped, and the emission asked not to wait.
    #[error(
        "the send queue is full and nothing in it can be dropped; try again in {retry_after:?}"
    )]
    Congested {
        /// When to try again.
        retry_after: Duration,
    },
    /// The mode needs an ordered stream and this path has none.
    #[error(
        "this path has no ordered stream, which {what} needs; emit with Mode::Latest, or put the \
         value instead"
    )]
    NoStream {
        /// What needs the stream (a mode, a stand, a message that fits no datagram).
        what: &'static str,
    },
    /// The request, as given, asks for something no sender does.
    #[error("{why}")]
    FixRequest {
        /// What is wrong and what to ask for instead.
        why: String,
    },
    /// The channel used its last sequence (2^63); it ends, and the next emission begins a new one.
    #[error(
        "the channel's sequence reached its limit and the channel ended: emit again to begin a \
         new channel (receivers ask again)"
    )]
    SequenceExhausted,
    /// This device's own failure.
    #[error("local failure: {reason}; fix this device")]
    Local {
        /// What failed.
        reason: String,
    },
}

impl EmitError {
    /// What to do about it, in the heap's vocabulary.
    pub fn next(&self) -> NextStep {
        match self {
            EmitError::NotWriter { .. } => NextStep::AskOwner,
            EmitError::NotReady { .. }
            | EmitError::Congested { .. }
            | EmitError::SequenceExhausted => NextStep::RetryLater,
            EmitError::TooLarge { .. }
            | EmitError::NoStream { .. }
            | EmitError::FixRequest { .. } => NextStep::FixRequest,
            EmitError::Local { .. } => NextStep::FixLocal,
        }
    }

    /// The refusal of `Latest` with [`Congestion::Block`].
    pub(crate) fn latest_blocks() -> Self {
        EmitError::FixRequest {
            why: "Latest never blocks; a newer emission replaces an older one. Use Reliable".into(),
        }
    }
}

/// Which channel modes a receiver joins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Modes {
    /// Join the `Latest` channels.
    pub latest: bool,
    /// Join the `Reliable` channels.
    pub reliable: bool,
    /// Join the `Window` channels.
    pub window: bool,
}

impl Modes {
    /// Every mode a sender offers.
    pub const ALL: Modes = Modes {
        latest: true,
        reliable: true,
        window: true,
    };

    /// Only `mode`.
    pub fn only(mode: ChannelMode) -> Modes {
        Modes {
            latest: mode == ChannelMode::Latest,
            reliable: mode == ChannelMode::Reliable,
            window: mode == ChannelMode::Window,
        }
    }

    /// Whether `mode` is joined.
    pub fn contains(&self, mode: ChannelMode) -> bool {
        match mode {
            ChannelMode::Latest => self.latest,
            ChannelMode::Reliable => self.reliable,
            ChannelMode::Window => self.window,
            // A query is not a message of a live channel: no `Modes` joins the `Ask` channel.
            ChannelMode::Ask => false,
        }
    }
}

impl Default for Modes {
    fn default() -> Self {
        Modes::ALL
    }
}

/// Whether `get` also receives emissions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Live {
    /// Receive emissions (the default).
    #[default]
    Emitted,
    /// Kept values only (a follower may read these; it takes no part in channels).
    Off,
}

/// How far a receiver trusts frames before a signed checkpoint covers them (docs/specs/channel.md,
/// Checkpoints).
///
/// **Checkpoints detect; they do not prevent.** Between two checkpoints a holder of the channel
/// key (any receiver the sender admitted, or a member relaying) can alter or invent frames under
/// the sender's key, and a [`Trust::Prompt`] receiver delivers them: authenticated as "a holder of
/// the key's" inside the window [`ChannelConfig::checkpoint`](super::config::ChannelConfig)
/// states, as the sender's after a checkpoint that lists the frame verified. Silence is not trust
/// either way: frames older than `max(4 x period, 100 ms)` that no verified checkpoint has been
/// received for make a `Prompt` receiver hold what follows, and none within 3 s ends the session
/// ([`EndReason::Unverifiable`](super::sessions::EndReason)).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Trust {
    /// Deliver a frame as soon as its AEAD opens (the default): lowest latency, forgeries by a
    /// key holder are delivered for at most the stated window and then exposed
    /// ([`GetNotice::Retracted`], [`crate::Alert::ChannelForgery`], evidence).
    #[default]
    Prompt,
    /// Deliver a frame only after a signed checkpoint that lists it (with the same hash)
    /// verified: it **prevents** delivery of a holder's forgeries, at up to one checkpoint period
    /// of latency (so it cannot meet the latency target). A frame the checkpoint does not list is
    /// dropped and is evidence. A checkpoint that was lost leaves its frames unlisted for good (a
    /// checkpoint covers only its own range): they are **dropped**, counted and told as
    /// [`GetNotice::Lagged`], never delivered unverified, as soon as a later checkpoint shows the
    /// range passed and after 3 s at the latest. A channel whose sender sends no checkpoints (its
    /// path has no stream) is never delivered to a `Verified` receiver: the `Items` are told
    /// [`EndReason::Unverifiable`](super::sessions::EndReason).
    Verified,
}

/// Which notices of the state of a space a [`GetOptions::state`] asks for: a small set, as
/// [`Modes`] is. Nothing asked is the default and costs the space nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StateNotices {
    /// [`GetNotice::Members`], [`GetNotice::Epoch`], [`GetNotice::Ready`] and
    /// [`GetNotice::EpochKey`]: told first with their values now (a reader that has them
    /// before anything changes), then each, **coalesced**, when it changes: a feed that is slow
    /// is told the latest value of each kind, never a lag. A put changes none of them and is
    /// told none.
    pub members: bool,
    /// [`GetNotice::Alert`]: the standing and refused alerts first, then the alerts as they are
    /// raised, in a queue of 64 (the rest is counted and told as [`GetNotice::Lagged`]).
    pub alerts: bool,
}

impl StateNotices {
    /// Nothing of the state: the default.
    pub const NONE: StateNotices = StateNotices {
        members: false,
        alerts: false,
    };
    /// The members, the epoch, whether the space is ready and whether the key is held.
    pub const MEMBERS: StateNotices = StateNotices {
        members: true,
        alerts: false,
    };
    /// The alerts.
    pub const ALERTS: StateNotices = StateNotices {
        members: false,
        alerts: true,
    };
    /// Everything of the state.
    pub const ALL: StateNotices = StateNotices {
        members: true,
        alerts: true,
    };

    /// Whether nothing is asked.
    pub fn is_empty(&self) -> bool {
        !self.members && !self.alerts
    }
}

impl std::ops::BitOr for StateNotices {
    type Output = StateNotices;

    fn bitor(self, other: StateNotices) -> StateNotices {
        StateNotices {
            members: self.members || other.members,
            alerts: self.alerts || other.alerts,
        }
    }
}

/// Which heads of a path `get` tells.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Heads {
    /// The winner of each path: the value `kept` reads. The default; what `get` always did.
    #[default]
    Winner,
    /// Every head, each as its own [`Kind::Kept`] with [`Kept::winner`] and
    /// [`Kept::supersedes`], at most [`HEADS_MAX`] per path (more is [`GetNotice::HeadsCapped`]),
    /// and [`GetNotice::HeadsEnded`] for a head that leaves with no successor. For a library that
    /// merges concurrent writes itself and puts the merge with `Heap::put_merged`. It tells
    /// heads, not history: a superseded entry is never told.
    All,
}

/// The most heads of one path an [`Heads::All`] stream tells.
pub const HEADS_MAX: usize = 64;

/// What a receiver of `get` asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetOptions {
    /// Deliver the kept values first, then the changes of kept values as they arrive (default
    /// `true`). With `false` the stream carries emissions only.
    pub kept: bool,
    /// Which heads of a path the kept values are: [`Heads::Winner`] (the default) or every head
    /// ([`Heads::All`]). Emissions are unaffected.
    pub heads: Heads,
    /// Whether to receive emissions (default [`Live::Emitted`]).
    pub live: Live,
    /// Which channel modes to join (default: all the senders offer).
    pub modes: Modes,
    /// Whether to wait for a signed checkpoint (default [`Trust::Prompt`]).
    pub trust: Trust,
    /// What a `Reliable` or `Window` receiver does when its queue is full: [`Congestion::Block`]
    /// stalls the stream (back pressure to the sender), [`Congestion::Drop`] discards the oldest and
    /// says [`GetNotice::Lagged`]. `Latest` ignores it. Default `Block`.
    pub congestion: Congestion,
    /// Ask the servers of the space a question: each answer is a [`Kind::Answered`] item and the
    /// stream says [`GetNotice::AnswersDone`] when every server asked has resolved. `None` (the
    /// default) asks nothing and `get` is what it always was. With `kept: false` and
    /// `live: Live::Off` the stream is a query alone: it ends after `AnswersDone`. See
    /// `docs/specs/query.md`.
    pub ask: Option<Ask>,
    /// The state of the space, told as notices ([`GetNotice::Members`], [`GetNotice::Epoch`],
    /// [`GetNotice::Ready`], [`GetNotice::EpochKey`], [`GetNotice::Alert`]): what a host that
    /// keeps a view of the space (who is listed, whether it is ready, what alerts stand) asks
    /// for, where it had a `watch`. Default [`StateNotices::NONE`]: nothing of it is told, and
    /// the space does no work for the stream. With `kept: false`, `live: Live::Off` and
    /// `ask: None` the stream is a **state feed**: it tells the notices and ends only when it is
    /// dropped, when the node stops or when the space is left. See [`StateNotices`].
    pub state: StateNotices,
}

impl Default for GetOptions {
    fn default() -> Self {
        GetOptions {
            kept: true,
            heads: Heads::Winner,
            live: Live::Emitted,
            modes: Modes::ALL,
            trust: Trust::Prompt,
            congestion: Congestion::Block,
            ask: None,
            state: StateNotices::NONE,
        }
    }
}

/// A kept value: what `kept` calls an `Item`, as `get` yields it.
///
/// The struct grows: build one with [`Kept::new`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Kept {
    /// The entry.
    pub id: EntryId,
    /// How long ago it was written, when known.
    pub as_of: Option<Duration>,
    /// The path has no value now: the item's bytes are empty and `id` is the entry that removed
    /// it (the entry this stream delivered last for the path when the register holds no head of
    /// it any more). With [`Heads::All`] a removal that is itself a head is told the same way:
    /// it is a head concurrent with the others.
    pub removed: bool,
    /// Whether this entry was the winner of its path (the head of highest rank) when it was
    /// told. [`Heads::Winner`]: always `true`. [`Heads::All`]: a snapshot, as another head can
    /// outrank it later; a reader that needs the winner now reads `Heap::kept`.
    pub winner: bool,
    /// The heads this stream had told at the path that are no longer heads once this item
    /// applies (at most [`HEADS_MAX`]), so a reader that keeps a value per head deletes them and
    /// inserts this one, and never holds a head the register has dropped. A head superseded
    /// through entries the stream never saw is listed too: it is the stream's heads that count,
    /// not the entries' `after`. [`Heads::Winner`]: always empty.
    pub supersedes: Vec<EntryId>,
    /// How many heads the path had when this was told, this one among them (0 for a removal
    /// the register holds no head of any more). **More than 1 says writers wrote concurrently**,
    /// in either mode: in [`Heads::Winner`] this value is the winner, not a merge, and the
    /// others are read with `Heap::kept_all` or a [`Heads::All`] stream. A later head that does
    /// not win is not told in [`Heads::Winner`]; the count is that of the moment of telling.
    pub heads: usize,
}

impl Kept {
    /// A kept value written by the entry `id`: the winner, the one head of its path, no value
    /// superseded, not a removal, of no stated age. The other fields are public: set them.
    pub fn new(id: EntryId) -> Kept {
        Kept {
            id,
            as_of: None,
            removed: false,
            winner: true,
            supersedes: Vec::new(),
            heads: 1,
        }
    }
}

/// An emission as received, or as this node's own `get` is given it (the local feed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Emitted {
    /// The channel's sequence of the message (the original one for a replay). Sequences are per
    /// author slot: `(slot, seq)` is the identity of an emission.
    pub seq: u64,
    /// The author slot of the channel the message came on: 0 for the device's own node and for
    /// every sender that predates slots, 1 and up for an app attached to the device that writes
    /// channels of its own. It says which of the device's authors wrote an item, never which app.
    pub slot: u16,
    /// What is left of a stated lifetime, for a standing value; `None` for a live emission.
    pub stands: Option<Duration>,
    /// Whether a signed checkpoint of the sender had listed this frame **before it was given**
    /// (an `Items` with [`Trust::Verified`] is given nothing else): the frame is then the
    /// sender's, not a key holder's. `false` for a [`Trust::Prompt`] `Items`: it is given the
    /// frame as soon as it opens under the channel's key, which every reader of the space holds,
    /// and the checkpoint that covers it comes later (a [`GetNotice::Retracted`] follows a frame
    /// it contradicts, and none follows a frame of a channel that sends no checkpoints). A
    /// `Prompt` item is therefore never marked verified afterwards. An item of this node's own
    /// emissions (the local feed, [`Heap::emit`](crate::Heap::emit) reaching this node's own `get`)
    /// is `true` at once for either trust: the node signed it itself and it never left the process.
    pub verified: bool,
}

/// What an item is.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Kind {
    /// A kept value: durable and signed by the device `Got::author` names (`Author::writer`), the register's head of its
    /// path.
    Kept(Kept),
    /// A live emission: not durable, never the current value of the path.
    Emitted(Emitted),
    /// A server's answer to this query (`GetOptions::ask`): not durable, not an entry, never
    /// the current value of a path and never told again.
    Answered(Answered),
}

/// Who wrote an item: the writer's person and device. One `Author` is shared by every item of a
/// session (an `Arc` in each [`Got`], cloned with one reference count), so an item does not carry
/// two names of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Author {
    /// The writer's person. For a kept value, the person of the trust context that validated the
    /// signing key of the entry. For an emission, the person of the sender's device as judged
    /// when the session was set up: the channel's, not proof that this frame is the sender's
    /// (see [`Emitted::verified`]).
    pub by: Name,
    /// The writer's device.
    pub writer: Name,
}

impl Author {
    /// The author `by` of `writer`'s device, shared.
    pub fn shared(by: Name, writer: Name) -> Arc<Author> {
        Arc::new(Author { by, writer })
    }
}

/// One item `get` yields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Got {
    /// The path, relative to the space.
    pub path: Name,
    /// The payload.
    pub bytes: Bytes,
    /// The writer's person (`author.by`) and device (`author.writer`).
    pub author: Arc<Author>,
    /// What it is.
    pub kind: Kind,
}

/// Why the live part of an `Items` ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LiveEnd {
    /// A sender's session ended.
    Ended {
        /// The sender's device.
        writer: Name,
        /// Why.
        reason: EndReason,
    },
    /// No path to any sender.
    NoPath {
        /// Why, and what to do.
        why: String,
    },
}

/// What an `Items` says besides items. The enum grows: match it with a wildcard arm.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum GetNotice {
    /// The consumer fell behind, or the mode dropped messages: this many were missed. Told for
    /// emissions (the mode dropped them: `Latest` past its bound, `Reliable` and `Window`
    /// with [`Congestion::Drop`], or a gap in the sequence) and for answers of a query (the
    /// answer queue holds 64 answers and 1 MiB: past it the oldest are dropped, in their place
    /// in the stream, and the server is never made to wait) and for the alerts of a state feed
    /// ([`StateNotices::ALERTS`]: 64 live alerts may wait unread, the later ones are dropped and
    /// counted until it has read them; the standing ones are told again to a new feed). A slow
    /// reader of kept values is never told this: it is given the current values again from the
    /// store, and the values of a state feed coalesce (the latest of each kind is told).
    Lagged {
        /// How many.
        missed: u64,
    },
    /// An applied entry was refused after the fact (a signed removal of its writer reached this
    /// device, a cut left it out): drop what was derived from it. Told for **every** such entry
    /// the stream's selector covers, whether or not this stream told it (a value it told and a
    /// later one superseded is refused too; an entry it never held is ignored by dropping
    /// nothing). An entry at a path the selector excludes is not told (the stream could not
    /// hold it); one whose path this device cannot say is told under any selector: a members or
    /// epoch entry, or a sealed write whose epoch key is no longer held. When the entry was the
    /// value this stream had told at its path, the value that stands is the one that follows,
    /// or none (a removal item) when the path has no head left (with [`Heads::All`]: a head
    /// this stream had told and still holds; what its withdrawal gives back, or
    /// [`GetNotice::HeadsEnded`] when it gives nothing back, follows). A kept feed that ends
    /// because its reader was removed tells first the withdrawals still queued of the entries
    /// it had told **and still holds as told** (the value it has at a path, or a head it has;
    /// an entry a later value of the path superseded is no longer held, and its withdrawal is
    /// not told then), then [`GetNotice::KeptEnded`]. A queue that overflowed does not tell the
    /// withdrawals it dropped: it counts them and tells [`GetNotice::WithdrawalsMissed`].
    Withdrawn {
        /// The entry.
        id: EntryId,
        /// Why.
        why: Refusal,
    },
    /// A kept feed's queue overflowed and dropped this many [`GetNotice::Withdrawn`] (a mass
    /// refusal: a revoked key's entries, a prolific writer's removal, while the reader was
    /// slow): the values the stream holds are made right again from the store (the heads are
    /// read again), but which entries were refused is not: it is not [`GetNotice::Lagged`],
    /// which says that emissions or answers were lost and which a slow reader of kept values
    /// is never told. A consumer that must see each refusal (an audit) knows it missed some; one
    /// that drops what it derived from each refused entry reads its derived data again, or
    /// takes the store's view (`Heap::kept`) as the truth. Told once the reader has read what
    /// was queued, and counts only withdrawals the stream would have been told. Attached: the
    /// holder's feed tells it as a held one does, and the app's own queue tells it for the
    /// withdrawals it dropped itself (and for those a holder change dropped with it), counting
    /// the `missed` of one it was told.
    WithdrawalsMissed {
        /// How many withdrawals were dropped.
        missed: u64,
    },
    /// The live part ended; kept data goes on. With author slots it keeps its meaning for the
    /// whole `Items`: no session of any slot of that sender is held (and none can be asked) any
    /// more. A slot that ends while the sender's others are held is told
    /// [`GetNotice::AuthorEnded`] instead.
    LiveEnded(LiveEnd),
    /// One author slot of a sender ended (`END`, a lapse, a demotion, the sender's death) and
    /// this device still holds a session of another slot of the same sender and mode: the others
    /// go on, and so does this `Items`. Told after what the slot had queued. When the last slot
    /// ends, [`GetNotice::LiveEnded`] is told as for any single channel. A slot replaced by a
    /// newer channel of the same slot is told to nobody.
    AuthorEnded {
        /// The sender's device.
        writer: Name,
        /// The author slot that ended: the `Emitted::slot` of its items.
        slot: u16,
        /// Why.
        reason: EndReason,
    },
    /// The kept part ended and gives nothing more, while the live part goes on: this device's
    /// person is no reader of the sealed space any more (a removal reached this node), or the
    /// feed had to read the heads again and could not trust the register (an entry of a sealed
    /// space is held closed, its path unknown, so a head may not be the current value of its
    /// path). `why` says which and what to do; a new `get` after that either goes on or is
    /// refused with the same reason.
    KeptEnded {
        /// Why, and what to do.
        why: String,
    },
    /// A signed checkpoint contradicted these emissions: a frame this `Items` was given for the
    /// writer's channel of author `slot` is not one the writer's checkpoint lists. Discard what
    /// was delivered with that slot and a `seq` from `from` to `to` (inclusive): sequences are
    /// per slot, so a sequence alone would name several authors' items. Delivered items stay
    /// delivered, nothing is taken back by the stream itself. When a frame that is not data (a
    /// `BIND`, a `HELLO`, a standing bracket) was contradicted, `to` is the highest sequence
    /// accepted at that time: what followed was read under a table or a state a key holder wrote.
    Retracted {
        /// The writer's device.
        writer: Name,
        /// The author slot of the channel the sequences are of.
        slot: u16,
        /// The first retracted sequence.
        from: u64,
        /// The last retracted sequence.
        to: u64,
    },
    /// Heads this stream told left the head set of `path` and no new head came with them
    /// (`Heads::All` only): a withdrawn entry with nothing to restore, or an entry that arrived
    /// already superseded and that superseded a head. A reader that keeps one value per head
    /// drops `ids`. Heads that a new item replaces are in that item's [`Kept::supersedes`]
    /// instead, and the entries of this notice are never told again, unless they return as
    /// items.
    HeadsEnded {
        /// The path.
        path: Name,
        /// The told heads that are no longer heads.
        ids: Vec<EntryId>,
    },
    /// Who the space lists (`GetOptions::state` with [`StateNotices::MEMBERS`]): the members as
    /// they are now, told first and at each change (the writers, the readers, a removal, the
    /// creation held). What [`Heap::members`](crate::Heap::members) answers at that moment. Not
    /// on the wire of the attach layer: the holder's `WATCH` never asks for it.
    Members(Members),
    /// The epoch writers seal in (`StateNotices::MEMBERS`), as [`Heap::epoch`](crate::Heap::epoch)
    /// answers: told first and whenever the epoch in force or whether it is complete changes.
    Epoch(Option<(EpochId, bool)>),
    /// Whether the first catch-up is done (`StateNotices::MEMBERS`), as
    /// [`Heap::ready`](crate::Heap::ready) answers: told first and at each change.
    Ready(bool),
    /// Whether a put of this node seals now (`StateNotices::MEMBERS`), as
    /// [`Heap::holds_epoch_key`](crate::Heap::holds_epoch_key) answers: told first and at each
    /// change (a key that arrives, an epoch that replaces the one it opens).
    EpochKey(bool),
    /// Something the host should know (`GetOptions::state` with [`StateNotices::ALERTS`]): first
    /// the standing alerts of the space (`Equivocation` and `RolledBack`, at most 32) and the
    /// `Refused` ones (the last 256), then each alert as it is raised. A feed that leaves more
    /// than 64 live alerts unread is told [`GetNotice::Lagged`] for the ones dropped.
    Alert(Alert),
    /// `path` has more than [`HEADS_MAX`] heads and this stream tells the [`HEADS_MAX`] of
    /// highest rank (`Heads::All` only): `hidden` heads of lower rank are not told. Told when
    /// the number changes, never silently: merge the heads told (`Heap::put_merged`) and the
    /// others follow as the register's heads change, or read all of them with
    /// [`Heap::kept_all`](crate::Heap::kept_all).
    HeadsCapped {
        /// The path.
        path: Name,
        /// How many heads of lower rank are not told.
        hidden: u32,
    },
    /// A query to one server failed (`GetOptions::ask`): `why` says what and, by
    /// [`QueryError::next`], what to do. Counted `failed` in [`GetNotice::AnswersDone`].
    QueryFailed {
        /// The server's device, or the space's name when no server is known.
        server: Name,
        /// Why.
        why: QueryError,
    },
    /// Every server a query asked has resolved, or its deadline passed (`GetOptions::ask`): told
    /// **once** per `get`, after the answers and failures that came before it. Each server
    /// asked is in exactly one bucket, so `asked == answered + refused + failed + silent`.
    /// `not_asked` counts the servers known beyond the 16 a query asks. The deadline is
    /// liveness, never correctness: an answer that came later was dropped and cannot be told
    /// from silence.
    AnswersDone {
        /// Servers the query addressed: each is in exactly one of the buckets below. A device
        /// named in `Targets::Devices` that is no writer is counted `failed` (a
        /// [`QueryError::NotWriter`] is told) and nothing is sent to it; a device that
        /// `Targets::Serving` or `Targets::Person` finds is no writer is not addressed and not
        /// counted.
        asked: u32,
        /// Servers that gave bytes.
        answered: u32,
        /// Servers whose handler refused (an [`Answered`] with a refusal).
        refused: u32,
        /// Servers a [`GetNotice::QueryFailed`] was told for.
        failed: u32,
        /// Servers that said nothing by the deadline (a `Pass`, a dropped query, a slow handler,
        /// a server that is down).
        silent: u32,
        /// Servers known and not asked, past the limit of 16.
        not_asked: u32,
    },
    /// The kept feed of this `Items` was reopened on a new holder (an attached `Heap` whose
    /// holder was lost and replaced, or that became the holder itself): told **before the first
    /// item of the reopened feed**. What the reopened listing gives is what this stream had not
    /// given, and a removal for a path it had given that has no value now (with
    /// [`Heads::All`]: [`GetNotice::HeadsEnded`] for the heads it had told that are no longer
    /// heads), so a reader may see a value it saw before and never an older one after a newer.
    /// The app's own notice: it is never on the wire of the attach layer, and a held `Heap`'s
    /// `Items` never tells it.
    HolderChanged,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_is_clamped_to_its_maximum_and_never_empty() {
        let big = Window {
            messages: 1 << 30,
            bytes: 1 << 40,
            age: Duration::from_secs(86_400),
        }
        .clamped();
        assert_eq!(big, Window::MAX);
        let none = Window {
            messages: 0,
            bytes: 0,
            age: Duration::ZERO,
        }
        .clamped();
        assert!(none.messages == 1 && none.bytes == 1 && none.age > Duration::ZERO);
        assert_eq!(Window::default(), Window::DEFAULT);
    }

    #[test]
    fn every_refusal_says_what_to_do() {
        use EmitError as E;
        let n = Name::root();
        let cases = [
            (
                E::NotWriter {
                    space: n.clone(),
                    why: "x".into(),
                },
                NextStep::AskOwner,
            ),
            (
                E::NotReady {
                    space: n,
                    why: "x".into(),
                },
                NextStep::RetryLater,
            ),
            (
                E::TooLarge {
                    what: "names in one channel",
                    size: 4097,
                    max: 4096,
                },
                NextStep::FixRequest,
            ),
            (
                E::Congested {
                    retry_after: Duration::from_millis(5),
                },
                NextStep::RetryLater,
            ),
            (E::NoStream { what: "Reliable" }, NextStep::FixRequest),
            (E::latest_blocks(), NextStep::FixRequest),
            (E::SequenceExhausted, NextStep::RetryLater),
            (E::Local { reason: "x".into() }, NextStep::FixLocal),
        ];
        for (error, next) in cases {
            assert_eq!(error.next(), next, "{error}");
            assert!(!error.to_string().is_empty());
        }
        assert!(E::latest_blocks().to_string().contains("Use Reliable"));
    }

    #[test]
    fn select_matches_a_path_exactly_and_a_prefix_below() {
        let n = |s: &str| s.parse::<Name>().unwrap();
        assert!(Select::Path(n("/a/b")).matches(&n("/a/b")));
        assert!(!Select::Path(n("/a/b")).matches(&n("/a/b/c")));
        assert!(Select::Prefix(n("/a")).matches(&n("/a/b/c")));
        assert!(Select::Prefix(Name::root()).matches(&n("/x")));
        assert!(!Select::Prefix(n("/a")).matches(&n("/b")));
    }
}

//! What a program and the one that keeps the collections say to each other of them.

use ndn_object::VersionName;
use ndn_packet::Name;
use ndn_refusal::Refused;

/// Who a collection is for. Its name says when it is private, and its rules whether anybody may
/// read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Sharing {
    /// This person alone, for good.
    Private,
    /// Whom the person lets in.
    Shared,
    /// Everybody reads.
    Public,
}

/// Who is in a collection.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Members {
    pub owner: Name,
    /// The owner among them.
    pub writers: Vec<Name>,
    /// Who only reads; nobody is named where everybody may.
    pub readers: Vec<Name>,
    /// Whether every list names the same people; else a person has to settle it.
    pub settled: bool,
    /// The version of the rules that says so: letting somebody go names it.
    pub version: Name,
    /// When anything made on another person's device came here last (ms since the Unix epoch), if
    /// anything did. To be shown; it decides nothing.
    pub heard: Option<u64>,
}

impl Members {
    #[doc(hidden)]
    pub fn new(
        owner: Name,
        writers: Vec<Name>,
        readers: Vec<Name>,
        settled: bool,
        version: Name,
        heard: Option<u64>,
    ) -> Members {
        Members {
            owner,
            writers,
            readers,
            settled,
            version,
            heard,
        }
    }
}

/// What is lost to everybody when somebody is let go, as it was shown: the very same is agreed
/// to by giving this back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lost(pub [u8; 32]);

/// What came of letting somebody go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LetGo {
    /// They are in it no more.
    Done,
    /// They still are: so many things they wrote would be lost, and are to be agreed to first.
    WouldLose { lost: Lost, count: u32 },
}

/// A collection whose lists, made apart, don't name the same people. Nobody can write in it
/// until a person says who is in.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Split {
    /// Whom every list names.
    pub everywhere: Vec<Name>,
    /// Whom only some name.
    pub apart: Vec<Name>,
    /// The owner's devices whose lists these are. One the person doesn't have any more may have
    /// been stolen: it is to be removed first.
    pub devices: Vec<Name>,
}

impl Split {
    #[doc(hidden)]
    pub fn new(everywhere: Vec<Name>, apart: Vec<Name>, devices: Vec<Name>) -> Split {
        Split {
            everywhere,
            apart,
            devices,
        }
    }
}

/// Whether the collections are kept up to date while no program uses them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeepSyncing {
    /// The person has not said, and it would cost battery: ask them once.
    Ask,
    On,
    Off,
}

/// What happened.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum What {
    /// This device was put back from a backup.
    Restored,
    /// Somebody signs as this other device of the person's, or it was put back from a backup.
    Copied { device: Name },
    /// Somebody else's device signed what no honest device signs.
    Odd,
    /// A device of the person's was removed, and something it wrote is lost.
    Lost { key: Name },
    /// The disk has little room, and nothing long is fetched before somebody reads it. It is
    /// told no more once there is room.
    DiskLow,
    /// The person's devices write more than this one can note: what one of them writes now would be
    /// lost if it were removed. It is told no more once there is room.
    Unrecorded,
    /// After a recovery of the person's identity on this device what they share is being signed
    /// anew. Told no more once that is done.
    SharedComing,
    /// It is done, and all that stood in so many collections before stands. Told once.
    SharedKept { collections: usize },
    /// It is done, and so many things that stood before don't in these collections; none named:
    /// it can't be told. Told no more once they do.
    SharedMissing {
        collections: Vec<Name>,
        things: usize,
    },
    /// The person's encryption key was changed more often than a device paired later can be given
    /// earlier ones: what stands in these collections from before opens on those that had it alone.
    /// Told on the device that pairs others, and no more once it opens on all.
    TooOldToGive { collections: Vec<Name> },
    /// None of the person's devices has a way to those of this collection's owner any more, as far
    /// as this one knows, and nothing came for seven days. It is told no more once something does.
    NoWay { collection: Name, owner: Name },
    /// Someone named in the rules in force of `collection` has no trust context on this device
    /// yet, and a look for it brought nothing. Told no more once their identity is here.
    UnknownMember { collection: Name, person: Name },
    /// Something of a newer ndn-agent, of the kind of this number, that this program doesn't
    /// know. [`Alert::why`] says it for a person all the same: show it.
    Newer { kind: u8 },
}

/// Something a person should hear of.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Alert {
    pub what: What,
    /// What was found and what to do.
    pub why: String,
}

impl Alert {
    #[doc(hidden)]
    pub fn new(what: What, why: String) -> Alert {
        Alert { what, why }
    }
}

/// What a stream says about what it gives: see [`Items`](crate::Items).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Notice {
    /// This many messages were not given.
    Lagged { missed: u64 },
    /// The connection was made anew: messages sent meanwhile were not given, and nobody can say
    /// whether there were any. What is kept and changed meanwhile comes next.
    Gap,
    /// The value that stands at `path` can't be read, and why. It is tried again now and then,
    /// and given if it can be. With the **empty path**: something is in the collection of which
    /// nobody here can say yet where, `version` for one (`RetryLater` 67), until
    /// [`NoneHidden`](Self::NoneHidden).
    Unreadable {
        path: Name,
        version: VersionName,
        why: Refused,
    },
    /// Nothing is in the collection any more of which nobody can say where it lies, as
    /// [`Unreadable`](Self::Unreadable) with the empty path had said: what isn't given isn't
    /// there.
    NoneHidden,
    /// The messages `from` to `to` of this channel were given and are **not proven** to be the
    /// device's: they are not to be shown as its.
    Retracted {
        device: Name,
        channel: u64,
        from: u64,
        to: u64,
    },
    /// Nothing more comes of a channel of this device, until it sends again.
    SenderEnded { device: Name, why: Refused },
    /// Nothing more comes, for good.
    KeptEnded { cause: Cause, why: Refused },
    /// Something came of a newer ndn-agent that this program doesn't know, and was left out:
    /// a value or a message may be missing. Told once over each connection.
    Newer { why: Refused },
}

/// Why a stream ended for good.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Cause {
    /// This person may read here no longer, or this app.
    NotAllowed,
    /// The collection isn't kept on this device any more.
    Gone,
    /// This program closed its [`Data`](crate::Data), or the service it runs itself.
    Closed,
    /// The service this program runs itself could not go on: `why` says what to do before the
    /// collections are opened again.
    Failed,
    /// This program and ndn-agent are of different versions, and one of them said something that
    /// can't be left out: `why` says which to update.
    Outdated,
}

impl Notice {
    /// What `notice` of one connection says; `Err`: that nothing more comes of it, and why.
    pub(crate) fn of(notice: ndn_channel::Notice) -> Result<Notice, Refused> {
        use ndn_channel::Notice as Of;
        Ok(match notice {
            Of::Lagged { missed } => Notice::Lagged { missed },
            Of::Retracted {
                device,
                channel,
                from,
                to,
            } => Notice::Retracted {
                device,
                channel,
                from,
                to,
            },
            Of::SenderEnded { device, why } => Notice::SenderEnded { device, why },
            Of::KeptEnded { why } => return Err(why),
        })
    }
}

/// What a program is told without having asked.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum News {
    /// A person should hear of this. Told again over each new connection, and to no app in a
    /// sandbox.
    Alert(Alert),
    /// The lists of this collection of the person's don't agree: see
    /// [`Collection::split`](crate::Collection::split). Told again over each new connection.
    Split(Name),
    /// This program may use the collection no longer.
    Ended { collection: Name, why: Refused },
}

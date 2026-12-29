//! What a program and the one that keeps the collections say to each other of them.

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
}

impl Members {
    #[doc(hidden)]
    pub fn new(
        owner: Name,
        writers: Vec<Name>,
        readers: Vec<Name>,
        settled: bool,
        version: Name,
    ) -> Members {
        Members {
            owner,
            writers,
            readers,
            settled,
            version,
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
}

impl Split {
    #[doc(hidden)]
    pub fn new(everywhere: Vec<Name>, apart: Vec<Name>) -> Split {
        Split { everywhere, apart }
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

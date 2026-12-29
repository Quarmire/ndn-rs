//! What a program needs to use the shared collections that another program of the person's keeps
//! on this device (`docs/specs/data-service.md`, §7b and §7d): [`Data`] and its [`Collection`]s.
//!
//! * **Everything runs in a tokio runtime** with its clock on: [`Data::open`] starts tasks there,
//!   and an [`Items`] is to be read there.
//! * **An app that may write in a collection speaks as the person.** What it saves and sends is
//!   signed by this device in the person's name. Neither other people nor the person's own
//!   programs can tell which app it was, or that it was one.
//! * **When a call is refused** its class says what helps: `RetryLater`, call it again;
//!   `FixRequest`, call it otherwise; `AskOwner`, the owner of the collection has to allow it;
//!   `FixLocal`, something on this device, with [`NOT_ALLOWED`] the person's own permission for
//!   this app.
//!
//! What is hidden here is between this crate and `ndn-data-service`, and changes with them.

use ndn_refusal::{NextStep, Reason};

/// The most octets of a path, without its outer type and length. A value has [`VALUE_MAX`] at
/// most, a message too.
pub const PATH_MAX: usize = 255;
/// Why something is refused to an app the person hasn't allowed it, or in a collection that
/// isn't there.
pub const NOT_ALLOWED: Reason = Reason::new(NextStep::FixLocal, 199);

mod data;
mod items;
mod leaves;
mod link;
mod queue;
#[doc(hidden)]
pub mod refusal;
mod remote;
#[cfg(test)]
mod tests;
mod tied;
mod types;
#[doc(hidden)]
pub mod wire;

pub use data::{Collection, Connecting, Data, LiveParts, NewsStream, Options, Session, Socket};
pub use items::Items;
#[doc(hidden)]
pub use leaves::{LeavesOut, is_left_out};
#[doc(hidden)]
pub use link::Board;
pub use ndn_channel::{Got, Kept, Message, Mode, Select};
pub use ndn_join::{Code, CodeEntry, CodeState, Offer, Role};
pub use ndn_object::VALUE_MAX;
#[doc(hidden)]
pub use queue::Queue;
#[doc(hidden)]
pub use remote::RemoteCore;
pub use types::{
    Alert, Cause, KeepSyncing, LetGo, Lost, Members, News, Notice, Sharing, Split, What,
};
